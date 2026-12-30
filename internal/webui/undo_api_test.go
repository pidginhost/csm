package webui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/store"
)

func TestRecordUndoEntryFitsLargestBulkUnblock(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	ips := make([]string, 0, 500)
	rows := make([]undoThreatRow, 0, 500)
	for _, prefix := range []string{"192.0.2.", "198.51.100."} {
		for octet := 0; octet < 250; octet++ {
			ip := fmt.Sprintf("%s%d", prefix, octet)
			ips = append(ips, ip)
			rows = append(rows, undoThreatRow{
				IP:        ip,
				Reason:    "web_attack",
				Source:    store.ThreatSourceAutoBlock,
				ExpiresAt: time.Now().Add(time.Hour),
			})
		}
	}
	req := bearerRequest("POST", "/api/v1/unblock-bulk", nil)
	token := s.recordUndoEntry(req, "firewall_bulk_unblock", undoInverseFirewallUnblock,
		"Unblocked 500 IPs", undoPayloadIPs{IPs: ips, RestoreThreats: rows})
	if token == "" {
		t.Fatal("largest bulk unblock payload returned no undo token")
	}
	entry, ok, err := store.Global().LatestUndoEntry(s.operatorKey(req))
	if err != nil || !ok {
		t.Fatalf("stored undo entry: ok=%v err=%v", ok, err)
	}
	var decoded undoPayloadIPs
	if err := decodeUndoPayload(entry.Payload, &decoded); err != nil {
		t.Fatalf("decode stored undo payload: %v", err)
	}
	if len(decoded.IPs) != 500 || len(decoded.RestoreThreats) != 500 {
		t.Fatalf("decoded payload has %d IPs and %d threat rows", len(decoded.IPs), len(decoded.RestoreThreats))
	}
}

// recordingBlocker captures every block/unblock call so the undo handler's
// dispatch can be observed without a real firewall engine.
type recordingBlocker struct {
	mu       sync.Mutex
	blocked  map[string]string
	timeouts map[string]time.Duration
	unblocks []string
}

func newRecordingBlocker() *recordingBlocker {
	return &recordingBlocker{
		blocked:  make(map[string]string),
		timeouts: make(map[string]time.Duration),
	}
}

func (b *recordingBlocker) BlockIP(ip, reason string, timeout time.Duration) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.blocked[ip] = reason
	b.timeouts[ip] = timeout
	return nil
}

func (b *recordingBlocker) UnblockIP(ip string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.unblocks = append(b.unblocks, ip)
	delete(b.blocked, ip)
	return nil
}

func bearerRequest(method, path string, body []byte) *http.Request {
	var req *http.Request
	if body == nil {
		req = httptest.NewRequest(method, path, nil)
	} else {
		req = httptest.NewRequest(method, path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer tok")
	return req
}

func TestUndoPendingEmptyWhenNoEntry(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	rec := httptest.NewRecorder()
	s.apiUndoPending(rec, bearerRequest("GET", "/api/v1/undo/pending", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var entry undoPendingView
	_ = json.Unmarshal(rec.Body.Bytes(), &entry)
	if entry.ID != "" {
		t.Fatalf("expected empty pending, got %+v", entry)
	}
}

func TestRecordUndoSurfacesPending(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	req := bearerRequest("POST", "/api/v1/undo/run", nil)
	id := s.recordUndoEntry(req, "threat_bulk_block", undoInverseThreatBlock,
		"Blocked 2 IPs", undoPayloadIPs{IPs: []string{"203.0.113.5", "198.51.100.7"}})
	if id == "" {
		t.Fatalf("recordUndoEntry returned empty id")
	}

	rec := httptest.NewRecorder()
	s.apiUndoPending(rec, bearerRequest("GET", "/api/v1/undo/pending", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("pending status=%d", rec.Code)
	}
	var view undoPendingView
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if view.ID != id {
		t.Fatalf("pending id=%s want=%s", view.ID, id)
	}
	if view.Inverse != undoInverseThreatBlock {
		t.Fatalf("inverse=%s", view.Inverse)
	}
	if view.ExpiresAt.Before(view.RecordedAt) {
		t.Fatal("expires_at must be after recorded_at")
	}
}

func TestUndoRunDispatchesInverseUnblock(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	blocker := newRecordingBlocker()
	s.blocker = blocker

	id := s.recordUndoEntry(bearerRequest("POST", "/api/v1/undo/run", nil),
		"threat_bulk_block", undoInverseThreatBlock,
		"Blocked 1 IP", undoPayloadIPs{IPs: []string{"203.0.113.9"}})

	rec := httptest.NewRecorder()
	body, _ := json.Marshal(undoRunRequest{ID: id})
	s.apiUndoRun(rec, bearerRequest("POST", "/api/v1/undo/run", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("run status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp undoRunResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Count != 1 {
		t.Fatalf("count=%d want=1", resp.Count)
	}
	if resp.Inverse != undoInverseThreatBlock {
		t.Fatalf("inverse=%s", resp.Inverse)
	}

	blocker.mu.Lock()
	defer blocker.mu.Unlock()
	if len(blocker.unblocks) != 1 || blocker.unblocks[0] != "203.0.113.9" {
		t.Fatalf("expected one unblock for 203.0.113.9, got %v", blocker.unblocks)
	}
}

func TestUndoRunDispatchesInverseReblock(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	blocker := newRecordingBlocker()
	s.blocker = blocker

	id := s.recordUndoEntry(bearerRequest("POST", "/api/v1/undo/run", nil),
		"firewall_bulk_unblock", undoInverseFirewallUnblock,
		"Unblocked 2 IPs", undoPayloadIPs{
			IPs:     []string{"203.0.113.10", "203.0.113.11"},
			Reason:  "Undo: re-block via CSM Web UI",
			Timeout: "24h",
		})

	body, _ := json.Marshal(undoRunRequest{ID: id})
	rec := httptest.NewRecorder()
	s.apiUndoRun(rec, bearerRequest("POST", "/api/v1/undo/run", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("run status=%d body=%s", rec.Code, rec.Body.String())
	}

	blocker.mu.Lock()
	defer blocker.mu.Unlock()
	if len(blocker.blocked) != 2 {
		t.Fatalf("expected 2 reblocked, got %+v", blocker.blocked)
	}
	if blocker.blocked["203.0.113.10"] == "" || blocker.blocked["203.0.113.11"] == "" {
		t.Fatalf("missing IP after reblock: %+v", blocker.blocked)
	}
}

func TestUndoReblockInvalidTimeoutFallsBackTo24Hours(t *testing.T) {
	for _, inverse := range []string{undoInverseThreatUnblock, undoInverseFirewallUnblock} {
		t.Run(inverse, func(t *testing.T) {
			blocker := newRecordingBlocker()
			s := &Server{blocker: blocker}
			payload, err := json.Marshal(undoPayloadIPs{
				IPs:     []string{"203.0.113.15"},
				Timeout: "not-a-duration",
			})
			if err != nil {
				t.Fatal(err)
			}

			resp, err := s.runUndoEntry(store.UndoEntry{Inverse: inverse, Payload: payload})
			if err != nil {
				t.Fatalf("runUndoEntry returned error for self-written timeout: %v", err)
			}
			if resp.Count != 1 {
				t.Fatalf("reblocked count = %d, want 1", resp.Count)
			}

			blocker.mu.Lock()
			defer blocker.mu.Unlock()
			if got := blocker.timeouts["203.0.113.15"]; got != 24*time.Hour {
				t.Errorf("fallback timeout = %v, want 24h", got)
			}
		})
	}
}

func TestUndoRunReblockRequiresFirewallEngine(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	id := s.recordUndoEntry(bearerRequest("POST", "/api/v1/undo/run", nil),
		"firewall_bulk_unblock", undoInverseFirewallUnblock,
		"Unblocked 1 IP", undoPayloadIPs{IPs: []string{"203.0.113.12"}})

	body, _ := json.Marshal(undoRunRequest{ID: id})
	rec := httptest.NewRecorder()
	s.apiUndoRun(rec, bearerRequest("POST", "/api/v1/undo/run", body))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("run status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "firewall engine not available") {
		t.Fatalf("body %q does not explain missing firewall engine", rec.Body.String())
	}
}

func TestUndoRunRejectsExpiredEntry(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	sdb := store.Global()
	id := s.recordUndoEntry(bearerRequest("POST", "/api/v1/undo/run", nil),
		"threat_bulk_block", undoInverseThreatBlock,
		"Blocked", undoPayloadIPs{IPs: []string{"203.0.113.20"}})

	// Backdate so the entry is past TTL.
	expireUndoEntry(t, sdb, id)

	body, _ := json.Marshal(undoRunRequest{ID: id})
	rec := httptest.NewRecorder()
	s.apiUndoRun(rec, bearerRequest("POST", "/api/v1/undo/run", body))
	if rec.Code != http.StatusGone {
		t.Fatalf("expected 410, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestUndoRunSecondConsumptionMisses(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	s.blocker = newRecordingBlocker()
	id := s.recordUndoEntry(bearerRequest("POST", "/api/v1/undo/run", nil),
		"threat_bulk_block", undoInverseThreatBlock,
		"Blocked", undoPayloadIPs{IPs: []string{"203.0.113.30"}})
	body, _ := json.Marshal(undoRunRequest{ID: id})

	rec := httptest.NewRecorder()
	s.apiUndoRun(rec, bearerRequest("POST", "/api/v1/undo/run", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("first run status=%d", rec.Code)
	}

	rec = httptest.NewRecorder()
	s.apiUndoRun(rec, bearerRequest("POST", "/api/v1/undo/run", body))
	if rec.Code != http.StatusGone {
		t.Fatalf("second run expected 410, got %d", rec.Code)
	}
}

func TestUndoRunWritesAuditEntry(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	s.blocker = newRecordingBlocker()
	id := s.recordUndoEntry(bearerRequest("POST", "/api/v1/undo/run", nil),
		"threat_bulk_block", undoInverseThreatBlock,
		"Blocked 1 IP", undoPayloadIPs{IPs: []string{"203.0.113.40"}})
	body, _ := json.Marshal(undoRunRequest{ID: id})

	rec := httptest.NewRecorder()
	s.apiUndoRun(rec, bearerRequest("POST", "/api/v1/undo/run", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("run status=%d", rec.Code)
	}

	entries := readUIAuditLog(s.cfg.StatePath, 20)
	found := false
	for _, e := range entries {
		if strings.HasPrefix(e.Action, "undo_") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected audit entry for undo, got %+v (audit path=%s)",
			entries, filepath.Join(s.cfg.StatePath, uiAuditFile))
	}
}

func TestUndoRunBulkWhitelistLegacyPayloadWithoutRestoreThreats(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	t.Cleanup(checks.SetGlobalThreatDBForTest(t.TempDir()))
	blocker := newFullBlocker()
	blocker.allowed["203.0.113.60"] = "CSM bulk whitelist"
	s.blocker = blocker

	tdb := checks.GetThreatDB()
	tdb.AddWhitelist("203.0.113.60")

	id := s.recordUndoEntry(bearerRequest("POST", "/api/v1/undo/run", nil),
		"threat_bulk_whitelist", undoInverseThreatWhitelist,
		"Whitelisted 1 IP", undoPayloadIPs{IPs: []string{"203.0.113.60"}})

	body, _ := json.Marshal(undoRunRequest{ID: id})
	rec := httptest.NewRecorder()
	s.apiUndoRun(rec, bearerRequest("POST", "/api/v1/undo/run", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("run status=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, ok := blocker.allowed["203.0.113.60"]; ok {
		t.Fatal("legacy undo left firewall allow rule in place")
	}
	if store.Global().IsWhitelisted("203.0.113.60") {
		t.Fatal("legacy undo left whitelist entry in place")
	}
}

func TestUndoBulkWhitelistSkipsExpiredRestoreThreat(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	t.Cleanup(checks.SetGlobalThreatDBForTest(t.TempDir()))

	ip := "203.0.113.61"
	id := s.recordUndoEntry(bearerRequest("POST", "/api/v1/undo/run", nil),
		"threat_bulk_whitelist", undoInverseThreatWhitelist,
		"Whitelisted 1 IP", undoPayloadIPs{
			IPs: []string{ip},
			RestoreThreats: []undoThreatRow{{
				IP:        ip,
				Reason:    "web attack",
				Source:    store.ThreatSourceAutoBlock,
				ExpiresAt: time.Now().Add(-time.Minute),
			}},
		})

	body, _ := json.Marshal(undoRunRequest{ID: id})
	rec := httptest.NewRecorder()
	s.apiUndoRun(rec, bearerRequest("POST", "/api/v1/undo/run", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("run status=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, ok := checks.GetThreatDB().Lookup(ip); ok {
		t.Fatal("undo restored an expired auto-block threat")
	}
	if _, found := store.Global().GetPermanentBlock(ip); found {
		t.Fatal("expired auto-block threat was resurrected in store")
	}
}

func TestUndoBulkWhitelistRestoresLegacyExpiringThreatAsTemporary(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	t.Cleanup(checks.SetGlobalThreatDBForTest(t.TempDir()))

	ip := "203.0.113.62"
	id := s.recordUndoEntry(bearerRequest("POST", "/api/v1/undo/run", nil),
		"threat_bulk_whitelist", undoInverseThreatWhitelist,
		"Whitelisted 1 IP", undoPayloadIPs{
			IPs: []string{ip},
			RestoreThreats: []undoThreatRow{{
				IP:        ip,
				Reason:    "legacy expiring auto-block",
				ExpiresAt: time.Now().Add(time.Hour),
			}},
		})

	body, _ := json.Marshal(undoRunRequest{ID: id})
	rec := httptest.NewRecorder()
	s.apiUndoRun(rec, bearerRequest("POST", "/api/v1/undo/run", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("run status=%d body=%s", rec.Code, rec.Body.String())
	}
	entry, found := store.Global().GetPermanentBlock(ip)
	if !found {
		t.Fatal("legacy expiring threat was not restored")
	}
	if entry.Source != store.ThreatSourceAutoBlock {
		t.Fatalf("restored source = %q, want autoblock", entry.Source)
	}
	if entry.ExpiresAt.IsZero() {
		t.Fatal("legacy expiring threat became a never-expiring row")
	}
}

func TestUndoBulkWhitelistRestoresAutoBlockThreatBesideFeed(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	t.Cleanup(checks.SetGlobalThreatDBForTest(t.TempDir()))

	const ip = "203.0.113.63"
	checks.SetThreatFeedForTest("spamhaus-drop", []string{ip}, nil)
	checks.GetThreatDB().AddWhitelist(ip)
	expiresAt := time.Now().Add(time.Hour)
	s.undoBulkWhitelist(undoPayloadIPs{
		IPs:            []string{ip},
		RestoreThreats: []undoThreatRow{{IP: ip, Reason: "web attack", Source: store.ThreatSourceAutoBlock, ExpiresAt: expiresAt}},
	}, new(firewall.PendingAudit))
	if match, _ := checks.GetThreatDB().LookupMatch(ip); match.Source != "web attack" || !match.ExpiresAt.Equal(expiresAt) {
		t.Errorf("match = %+v, want the auto-block evidence with its deadline", match)
	}
	if entry, found := store.Global().GetPermanentBlock(ip); !found || entry.Source != store.ThreatSourceAutoBlock {
		t.Errorf("stored row = %+v (found %v), want the auto-block row", entry, found)
	}
}

// expireUndoEntry backdates the named entry's recorded_at past the TTL
// window so handlers treat it as expired, without forcing a real-time sleep.
func expireUndoEntry(t *testing.T, sdb *store.DB, id string) {
	t.Helper()
	if sdb == nil {
		t.Fatal("store unavailable")
	}
	if err := store.RewriteUndoEntryRecordedAt(sdb, id, time.Now().Add(-2*store.UndoTTL)); err != nil {
		t.Fatalf("backdate entry: %v", err)
	}
}
