package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

type enrichedResponse struct {
	Findings      []enrichedFinding `json:"items"`
	Total         int               `json:"total"`
	CriticalCount int               `json:"critical_count"`
	Version       string            `json:"version"`
}

func getEnriched(t *testing.T, s *Server, query string) enrichedResponse {
	t.Helper()
	w := httptest.NewRecorder()
	s.apiFindingsEnriched(w, httptest.NewRequest(http.MethodGet, "/api/v1/findings/enriched?"+query, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var resp enrichedResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

// The dashboard asks for ?limit=20 and shows the first critical and high
// findings. The limit returns the most severe findings, newest first, while
// the counts still cover every active finding.
func TestEnrichedFindingsLimitReturnsMostSevereFirst(t *testing.T) {
	s := newTestServer(t, "tok")
	now := time.Now()
	s.store.SetLatestFindings([]alert.Finding{
		{Check: "perf_memory", Severity: alert.Warning, Message: "w", Timestamp: now},
		{Check: "webshell", Severity: alert.Critical, Message: "old critical", Timestamp: now.Add(-time.Hour)},
		{Check: "ssh_keys", Severity: alert.High, Message: "h", Timestamp: now},
		{Check: "webshell", Severity: alert.Critical, Message: "new critical", Timestamp: now},
	})

	resp := getEnriched(t, s, "limit=3")
	if len(resp.Findings) != 3 {
		t.Fatalf("got %d findings, want 3", len(resp.Findings))
	}
	got := []string{resp.Findings[0].Message, resp.Findings[1].Message, resp.Findings[2].Message}
	if got[0] != "new critical" || got[1] != "old critical" || got[2] != "h" {
		t.Fatalf("order = %v, want most severe first, newest first within a severity", got)
	}
	if resp.Total != 4 || resp.CriticalCount != 2 {
		t.Fatalf("total=%d critical=%d, want counts over all 4", resp.Total, resp.CriticalCount)
	}
}

func TestEnrichedFindingsLimitSortsWithoutTruncating(t *testing.T) {
	s := newTestServer(t, "tok")
	now := time.Now()
	s.store.SetLatestFindings([]alert.Finding{
		{Check: "perf_memory", Severity: alert.Warning, Message: "warning", Timestamp: now},
		{Check: "ip_reputation", Severity: alert.Critical, Message: "Known malicious IP accessing server: 203.0.113.7 (spamhaus)", Timestamp: now.Add(-time.Hour)},
	})
	for _, query := range []string{"limit=2", "limit=20"} {
		got := getEnriched(t, s, query)
		if len(got.Findings) != 2 || got.Findings[0].Check != "ip_reputation" || got.Total != 2 {
			t.Errorf("%s: got %+v, want both findings in severity order", query, got)
		}
	}
}

// ip_reputation rows for one address merge into one row whose message lists
// the sources; a new source changes the row and so the version.
func TestEnrichedFindingsVersionTracksIPReputation(t *testing.T) {
	s := newTestServer(t, "tok")
	now := time.Now()
	s.store.SetLatestFindings([]alert.Finding{
		{Check: "ip_reputation", Severity: alert.High, Message: "Known malicious IP accessing server: 203.0.113.7 (abuseipdb)", Timestamp: now},
	})
	before := getEnriched(t, s, "fields=version").Version
	s.store.SetLatestFindings([]alert.Finding{
		{Check: "ip_reputation", Severity: alert.High, Message: "Known malicious IP accessing server: 203.0.113.7 (abuseipdb)", Timestamp: now},
		{Check: "ip_reputation", Severity: alert.High, Message: "Known malicious IP accessing server: 203.0.113.7 (spamhaus)", Timestamp: now},
	})
	after := getEnriched(t, s, "fields=version")
	if after.Total != 1 || after.Version == before {
		t.Fatalf("total=%d, version %q -> %q; want one merged row with a new version", after.Total, before, after.Version)
	}
}

// The Findings page polls only to learn whether the list changed. With
// fields=version it gets a version of the list instead of the whole list.
func TestEnrichedFindingsVersionOnly(t *testing.T) {
	s := newTestServer(t, "tok")
	now := time.Now()
	s.store.SetLatestFindings([]alert.Finding{{Check: "webshell", Severity: alert.Critical, Message: "a", Timestamp: now}})

	full := getEnriched(t, s, "")
	if full.Version == "" {
		t.Fatal("full response carries no version")
	}
	v1 := getEnriched(t, s, "fields=version")
	if v1.Version != full.Version || len(v1.Findings) != 0 || v1.Total != 1 {
		t.Fatalf("version-only = %+v, want the same version, no list, total 1", v1)
	}
	if again := getEnriched(t, s, "fields=version"); again.Version != v1.Version {
		t.Fatal("version changed without a change to findings")
	}

	s.store.SetLatestFindings([]alert.Finding{
		{Check: "webshell", Severity: alert.Critical, Message: "a", Timestamp: now},
		{Check: "webshell", Severity: alert.High, Message: "b", Timestamp: now},
	})
	if v2 := getEnriched(t, s, "fields=version"); v2.Version == v1.Version {
		t.Fatal("version unchanged after a finding appeared")
	}
}

// A listed file whose content changes is a new detection with the same key;
// the page must offer the new list, or a dismiss from it is refused as stale.
func TestEnrichedFindingsVersionTracksContent(t *testing.T) {
	s := newTestServer(t, "tok")
	f := alert.Finding{Check: "yara_match_scheduled", Severity: alert.Critical, Message: "YARA rule match [webshell_generic]: /home/a/public_html/x.php",
		FilePath: "/home/a/public_html/x.php", ContentSHA256: strings.Repeat("a", 64), Timestamp: time.Now()}
	s.store.SetLatestFindings([]alert.Finding{f})
	before := getEnriched(t, s, "fields=version").Version

	f.ContentSHA256 = strings.Repeat("b", 64)
	s.store.SetLatestFindings([]alert.Finding{f})
	if after := getEnriched(t, s, "fields=version").Version; after == before {
		t.Fatal("version unchanged after the listed file's content changed")
	}
}

// A refreshed observation can name another mailbox without changing the
// finding key. A domain can match even when a path glob cannot name a mailbox.
func TestEnrichedFindingsVersionTracksMailScope(t *testing.T) {
	s := newTestServer(t, "")
	f := alert.Finding{Check: "email_filter_exfil", Severity: alert.Critical, Message: "Mail redirect", Timestamp: time.Now()}
	var before string
	for _, tc := range []struct{ address, target, domain, file string }{
		{"alice@example.com", "alice@example.com", "example.com", ""},
		{"bob@example.com", "bob@example.com", "example.com", ""},
		{"bob@example.com", "bob@example.com", "example.com", "/home/bob/etc/filter"},
		{"bob@example.com", "bob@example.com", "example.com", "/home/bob/etc/filter|team"},
		{"team|bob@example.com", "team|bob@example.com", "example.com", "/home/bob/etc/filter"},
		{"a/b@example.com", "", "example.com", ""},
		{"a/b@example.org", "", "example.org", ""},
	} {
		f.Mailbox = tc.address
		f.FilePath = tc.file
		s.store.SetLatestFindings([]alert.Finding{f})
		full := getEnriched(t, s, "")
		poll := getEnriched(t, s, "fields=version")
		if len(full.Findings) != 1 || full.Findings[0].MailTarget != tc.target || full.Findings[0].MailDomain != tc.domain {
			t.Errorf("mailbox %q: want target %q and domain %q, got %+v", tc.address, tc.target, tc.domain, full.Findings)
		}
		if poll.Total != 1 || poll.Version != full.Version || poll.Version == before {
			t.Errorf("mailbox %q: total %d, versions %q, %q, previous %q", tc.address, poll.Total, full.Version, poll.Version, before)
		}
		before = poll.Version
	}
}

func TestEnrichedFindingsVersionStableAcrossReorderedObservations(t *testing.T) {
	s := newTestServer(t, "tok")
	now := time.Now()
	a := alert.Finding{Check: "ip_reputation", Severity: alert.High,
		Message: "Known malicious IP accessing server: 203.0.113.7 (abuseipdb)", Timestamp: now}
	b := a
	b.Message = "Known malicious IP accessing server: 203.0.113.7 (spamhaus)"
	b.Timestamp = now.Add(-time.Minute)
	f := alert.Finding{Check: "yara_match_scheduled", Severity: alert.Critical,
		Message:  "YARA rule match [webshell_generic]: /home/a/public_html/x.php",
		FilePath: "/home/a/public_html/x.php", ContentSHA256: strings.Repeat("a", 64), Timestamp: now}
	s.store.SetLatestFindings([]alert.Finding{a, b, f})
	before := getEnriched(t, s, "")
	if before.Total != 2 {
		t.Fatalf("total = %d, want a merged IP row and a file finding", before.Total)
	}
	if before.Findings[1].Key != a.Key() {
		t.Fatal("initial merged IP row must use the first source's key")
	}

	a.Timestamp = now.Add(time.Minute)
	b.Timestamp = now.Add(2 * time.Minute)
	f.Timestamp = a.Timestamp
	s.store.SetLatestFindings([]alert.Finding{f, b, a})
	for _, query := range []string{"", "fields=version"} {
		after := getEnriched(t, s, query)
		if after.Total != before.Total || after.Version != before.Version {
			t.Errorf("%s: total=%d version=%q, want total=%d version=%q", query, after.Total, after.Version, before.Total, before.Version)
		}
		if query == "" && after.Findings[1].Key != b.Key() {
			t.Fatal("reordered merged IP row must use the other source's key")
		}
	}
}
