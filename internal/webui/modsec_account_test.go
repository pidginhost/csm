package webui

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

func TestModSecAccountHistoryUsesTheRecordedSiteAccount(t *testing.T) {
	s := newTestServerWithBbolt(t, "")
	f := alert.Finding{
		Check: "modsec_block_realtime", Message: "Denied request", Timestamp: time.Now(),
		Domain: "example.com", SourceIP: "192.0.2.1", TenantID: "hosted", Severity: alert.High,
	}
	unknown := f
	unknown.TenantID = ""
	unknown.Domain = "unknown.example.com"
	unknown.Message = "Request for /home/other/file"
	s.store.AppendHistory([]alert.Finding{f, unknown})
	s.store.SetLatestFindings([]alert.Finding{f, unknown})
	if got := findingAccount(unknown); got != "" || accountFindingMatches(unknown, "other", []string{"/home/other/"}) {
		t.Errorf("unknown site attributed to %q or matched the account mentioned in its URI", got)
	}
	if got := s.accountsAtRisk(); len(got) != 0 {
		t.Errorf("request targets reported as accounts at risk: %+v", got)
	}
	rows, total := s.readHistoryPage(historyQuery{search: "HOSTED", severity: -1}, 10, 0)
	if total != 1 || len(rows) != 1 || rows[0].TenantID != "hosted" {
		t.Errorf("account history search returned %+v (total %d)", rows, total)
	}
	for name, want := range map[string]int{"hosted": 1, "other": 0} {
		w := httptest.NewRecorder()
		s.apiIncident(w, httptest.NewRequest("GET", "/api/v1/incident?account="+name, nil))
		var events []timelineEvent
		decodeItems(t, w.Body.Bytes(), &events)
		if len(events) != want {
			t.Errorf("timeline for %s returned %d events, want %d", name, len(events), want)
		}
	}
}

func TestModSecTimelineFindsLegacyClient(t *testing.T) {
	s := newTestServerWithBbolt(t, "")
	s.store.AppendHistory([]alert.Finding{{
		Check: "modsec_warning_realtime", Message: "WAF warning", Timestamp: time.Now(),
		Details: `[client 192.0.2.3] ModSecurity: Warning. [id "9900008"] [uri "/x"]`,
	}})
	w := httptest.NewRecorder()
	s.apiIncident(w, httptest.NewRequest("GET", "/api/v1/incident?ip=192.0.2.3", nil))
	var events []timelineEvent
	decodeItems(t, w.Body.Bytes(), &events)
	if len(events) != 1 || events[0].Source != "history" {
		t.Fatalf("missing legacy history event: %+v", events)
	}
}
