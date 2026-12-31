package webui

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/attackdb"
)

// seedAttackDB installs a test attack database populated with `recs`.
// The global is restored to nil on test cleanup so parallel suites
// inside the same test binary stay isolated.
func seedAttackDB(t *testing.T, recs map[string]*attackdb.IPRecord) {
	t.Helper()
	attackdb.SetGlobal(attackdb.NewForTest(recs))
	t.Cleanup(func() { attackdb.SetGlobal(nil) })
}

// --- apiThreatTopAttackers with live attackdb -------------------------

// The handler with an initialized attackdb must return JSON that
// enriches each record with the unified-score/verdict shape, sorted
// by threat score descending.
func TestAPIThreatTopAttackersReturnsEnrichedRecords(t *testing.T) {
	now := time.Now()
	seedAttackDB(t, map[string]*attackdb.IPRecord{
		"198.51.100.10": {
			IP:          "198.51.100.10",
			ThreatScore: 90,
			EventCount:  20,
			FirstSeen:   now.Add(-time.Hour),
			LastSeen:    now,
		},
		"198.51.100.20": {
			IP:          "198.51.100.20",
			ThreatScore: 60,
			EventCount:  5,
			FirstSeen:   now.Add(-30 * time.Minute),
			LastSeen:    now,
		},
	})

	s := newTestServer(t, "tok")
	w := httptest.NewRecorder()
	s.apiThreatTopAttackers(w, httptest.NewRequest("GET", "/?limit=50", nil))
	if w.Code != 200 {
		t.Fatalf("status: %d", w.Code)
	}
	var results []map[string]any
	decodeItems(t, w.Body.Bytes(), &results)
	if len(results) != 2 {
		t.Fatalf("expected 2 records, got %d: %+v", len(results), results)
	}
	// Sort is by threat_score DESC: 90 then 60.
	if score0, _ := results[0]["threat_score"].(float64); int(score0) != 90 {
		t.Errorf("first record threat_score: got %v, want 90", results[0]["threat_score"])
	}
	if score1, _ := results[1]["threat_score"].(float64); int(score1) != 60 {
		t.Errorf("second record threat_score: got %v, want 60", results[1]["threat_score"])
	}
	// Enrichment fields must be present in the JSON shape.
	for _, key := range []string{"unified_score", "verdict", "abuse_score", "in_threat_db", "currently_blocked"} {
		if _, ok := results[0][key]; !ok {
			t.Errorf("expected enrichment field %q in response", key)
		}
	}
}

// --- apiThreatEvents with live attackdb -------------------------------

// With an initialized attackdb and no events for the queried IP,
// the handler must return [] (empty JSON array), not null.
func TestAPIThreatEventsEmptyArrayForUnknownIP(t *testing.T) {
	seedAttackDB(t, map[string]*attackdb.IPRecord{
		"198.51.100.30": {IP: "198.51.100.30", ThreatScore: 50, EventCount: 1},
	})

	s := newTestServer(t, "tok")
	w := httptest.NewRecorder()
	s.apiThreatEvents(w, httptest.NewRequest("GET", "/?ip=198.51.100.99", nil))
	if w.Code != 200 {
		t.Fatalf("status: %d", w.Code)
	}
	// Expect "[]\n" or "[]"; must not be "null".
	body := w.Body.String()
	if body == "null\n" || body == "null" {
		t.Errorf("unknown-IP response must be [], got %q", body)
	}
}

// --- apiThreatDBStats reports attack_db block when globals are live ---

// With the attack DB global initialized, the response must include the
// `attack_db` key with total_ips + top_line. The nil-DB branch stays
// covered by the existing TestAPIThreatDBStatsWithStateInitializedFinalCoverage.
func TestAPIThreatDBStatsIncludesAttackDB(t *testing.T) {
	seedAttackDB(t, map[string]*attackdb.IPRecord{
		"198.51.100.40": {IP: "198.51.100.40", ThreatScore: 75, EventCount: 3},
	})

	s := newTestServer(t, "tok")
	w := httptest.NewRecorder()
	s.apiThreatDBStats(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 200 {
		t.Fatalf("status: %d", w.Code)
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v (body=%s)", err, w.Body.String())
	}
	adb, ok := out["attack_db"].(map[string]any)
	if !ok {
		t.Fatalf("expected attack_db key, got %+v", out)
	}
	if total, _ := adb["total_ips"].(float64); int(total) != 1 {
		t.Errorf("total_ips: got %v, want 1", adb["total_ips"])
	}
}

// --- apiThreatStats with initialized attackdb ------------------------

// Without attackdb the handler returns an error payload; with it
// initialized the handler returns the Stats() map.
func TestAPIThreatStatsReturnsStatsWhenInitialized(t *testing.T) {
	seedAttackDB(t, map[string]*attackdb.IPRecord{
		"198.51.100.50": {IP: "198.51.100.50", ThreatScore: 80, EventCount: 6},
	})

	s := newTestServer(t, "tok")
	w := httptest.NewRecorder()
	s.apiThreatStats(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 200 {
		t.Fatalf("status: %d", w.Code)
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v (body=%s)", err, w.Body.String())
	}
	// Error branch sets {"error": "..."}; success path returns a
	// different shape (total IPs, etc.). Either way the response must
	// not carry the "error" key when attackdb is live.
	if _, hasErr := out["error"]; hasErr {
		t.Errorf("expected stats payload, got error response: %+v", out)
	}
}

// Spam-only records score 0 and never reach a top-N list by threat score,
// so the spam filter asks the server for spam senders.
func TestTopAttackersSpamOnly(t *testing.T) {
	now := time.Now()
	seedAttackDB(t, map[string]*attackdb.IPRecord{
		"198.51.100.30": {IP: "198.51.100.30", ThreatScore: 80, EventCount: 5, FirstSeen: now, LastSeen: now},
		"198.51.100.31": {IP: "198.51.100.31", FirstSeen: now, LastSeen: now,
			Mail: &attackdb.MailEvidence{Spam: 3, SpamMass: 3, MassAt: now, LastSpam: now}},
		"198.51.100.32": {IP: "198.51.100.32", FirstSeen: now, LastSeen: now,
			Mail: &attackdb.MailEvidence{Spam: 2, SpamMass: 2, MassAt: now, LastSpam: now}},
	})
	s := newTestServer(t, "tok")

	w := httptest.NewRecorder()
	s.apiThreatTopAttackers(w, httptest.NewRequest("GET", "/?limit=50&spam_only=1", nil))
	var spam []map[string]any
	decodeItems(t, w.Body.Bytes(), &spam)
	if len(spam) != 2 || spam[0]["ip"] != "198.51.100.31" || spam[1]["ip"] != "198.51.100.32" {
		t.Fatalf("spam senders = %+v", spam)
	}
	for i, want := range []float64{60, 50} {
		if spam[i]["spam_score"] != want || spam[i]["mail"] == nil {
			t.Errorf("row %d = %+v, want spam_score %v and a mail section", i, spam[i], want)
		}
	}

	w = httptest.NewRecorder()
	s.apiThreatTopAttackers(w, httptest.NewRequest("GET", "/?limit=50", nil))
	var all []map[string]any
	decodeItems(t, w.Body.Bytes(), &all)
	if len(all) != 3 || all[0]["ip"] != "198.51.100.30" {
		t.Fatalf("all attackers = %+v", all)
	}
	for _, row := range all[1:] {
		if row["spam_score"] == nil {
			t.Errorf("spam-only row without spam_score: %+v", row)
		}
	}
	if _, ok := all[0]["spam_score"]; ok {
		t.Errorf("attacked row without mail evidence carries spam_score: %+v", all[0])
	}
}

// Spam from two addresses of one IPv6 /64 lists as one row named by the network.
func TestThreatTopAttackersListsNetworkRecord(t *testing.T) {
	now := time.Now()
	db := attackdb.NewForTest(nil)
	db.RecordMailVerdict("2001:db8:1:2::1", true, now)
	db.RecordMailVerdict("2001:db8:1:2::2", true, now)
	prev := attackdb.Global()
	attackdb.SetGlobal(db)
	t.Cleanup(func() { attackdb.SetGlobal(prev) })

	s := newTestServer(t, "tok")
	w := httptest.NewRecorder()
	s.apiThreatTopAttackers(w, httptest.NewRequest("GET", "/api/v1/threat/top-attackers?spam_only=1", nil))
	if w.Code != 200 {
		t.Fatalf("status: %d", w.Code)
	}
	var rows []map[string]any
	decodeItems(t, w.Body.Bytes(), &rows)
	if len(rows) != 1 || rows[0]["ip"] != "2001:db8:1:2::/64" || rows[0]["spam_score"] != float64(50) {
		t.Fatalf("spam senders = %+v, want one 2001:db8:1:2::/64 row with spam_score 50", rows)
	}
	if _, ok := rows[0]["spam_network"]; ok {
		t.Fatalf("a listed record carries spam_network: %+v", rows[0])
	}
}

func TestThreatIPAlternateIPv6KeepsAddressEvidence(t *testing.T) {
	const ip = "2001:db8:1:2::7"
	const network = "2001:db8:1:2::/64"
	now := time.Now()
	previous := attackdb.Global()
	t.Cleanup(func() { attackdb.SetGlobal(previous) })
	for _, mass := range []float64{1, 2, 4} {
		db := attackdb.NewForTest(map[string]*attackdb.IPRecord{
			ip: {IP: ip, EventCount: 3, ThreatScore: 45,
				Mail: &attackdb.MailEvidence{AuthAttacks: 3, LastAuthAttack: now,
					Spam: 4, SpamMass: mass, MassAt: now, LastSpam: now}},
		})
		db.RecordMailVerdict(ip, true, now)
		db.RecordMailVerdict(ip, true, now)
		attackdb.SetGlobal(db)
		s := newTestServer(t, "tok")
		w := httptest.NewRecorder()
		s.apiThreatIP(w, httptest.NewRequest("GET", "/api/v1/threat/ip?ip=2001:0DB8:0001:0002:0:0:0:7", nil))
		if w.Code != 200 {
			t.Fatalf("status = %d", w.Code)
		}
		var got struct {
			IP           string             `json:"ip"`
			LocalScore   int                `json:"local_score"`
			AttackRecord *attackdb.IPRecord `json:"attack_record"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.IP != ip {
			t.Fatalf("lookup IP = %q, want %q", got.IP, ip)
		}
		rec := got.AttackRecord
		if rec == nil || rec.EventCount != 3 || rec.Mail == nil || rec.Mail.AuthAttacks != 3 || got.LocalScore != 45 {
			t.Fatalf("alternate spelling lost address evidence: %+v", got)
		}
		wantSpam, wantNetwork := 2, network
		if mass > 2 {
			wantSpam, wantNetwork = 4, ""
		}
		if rec.Mail.Spam != wantSpam || rec.SpamNetwork != wantNetwork {
			t.Fatalf("mass %v: spam=%d network=%q, want %d %q", mass, rec.Mail.Spam, rec.SpamNetwork, wantSpam, wantNetwork)
		}
	}
}

func TestThreatAPIRefusesAVerdictWithoutFirewallRows(t *testing.T) {
	const ip = "192.0.2.27"
	seedAttackDB(t, map[string]*attackdb.IPRecord{ip: {IP: ip, ThreatScore: 20, EventCount: 2, LastSeen: time.Now()}})
	s := newTestServer(t, "")
	writeCorruptFirewallState(t, s.cfg.StatePath)
	single := httptest.NewRecorder()
	s.apiThreatIP(single, httptest.NewRequest("GET", "/?ip="+ip, nil))
	assertJSONError(t, "lookup", single, 500)
	batch := httptest.NewRecorder()
	s.apiThreatTopAttackers(batch, httptest.NewRequest("GET", "/", nil))
	assertJSONError(t, "batch", batch, 500)
}
