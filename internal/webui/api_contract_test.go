package webui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/health"
	"github.com/pidginhost/csm/internal/mailfwd/inventory"
	"github.com/pidginhost/csm/internal/queuehealth"
	"github.com/pidginhost/csm/internal/store"
)

func TestAPIStatusCarriesHealthSnapshotContract(t *testing.T) {
	now := time.Date(2026, 5, 12, 10, 0, 0, 0, time.UTC)
	queues := map[string]queuehealth.Status{"findings.ingest": {
		Status: "degraded", Reason: "backlog_lag", Depth: 10, Capacity: 500,
		InFlight: 2, DroppedTotal: 17, RecentDrops: 3, LagSeconds: 90, ProcessingSeconds: 12,
	}}
	s := &Server{cfg: capsTestCfg(), startTime: now.Add(-time.Hour), version: "test"}
	// The admission view is present only from a ledger owner; the contract
	// covers it too.
	verdictClass := "timeout"
	session, reset := "0123456789abcdef0123456789abcdef", "startup"
	adm := &health.AdmissionStatus{CheckedAt: now, Ledger: &admission.LedgerStatus{}, Ingress: &admission.IngressHealth{Admitting: true},
		Owner: &health.AdmissionOwner{Error: "fixture start failure", TickError: "fixture clock failure", ClockDegraded: true, ClockDegradedSeconds: 60, ClockHeld: true, ClockWaitSeconds: 60, LastTick: now,
			CeilingSource: "default", Import: &health.AdmissionImport{Units: 1, At: now, Error: "fixture read failure"}, InventoryAt: now, InventoryError: "fixture inventory failure",
			DamageError: "fixture ledger damage", ExecutionHeld: "fixture execution hold", AuditError: "fixture audit delivery failure",
			TurnError: "fixture turn failure", RetirementError: "fixture retirement fault", RetirementHeldBy: "engine", ExecutionHeldBy: "firewall", BlockEntries: []string{"scan"}, PreviewFlips: []string{"long"}, PreviewEntries: []string{"netblock"},
			Verdict: &health.AdmissionVerdict{Enabled: true, LastError: &verdictClass, LastErrorAt: &now},
			DryRun: &health.AdmissionDryRun{Active: true, SessionID: &session, Since: &now, ResetReason: &reset,
				ModelledKinds: []string{"block_ip"}, PredictionScope: "ceiling_and_temporary_capacity",
				Occupancy: &health.AdmissionDryRunOccupancy{Actual: 8}, Ceiling: &health.AdmissionDryRunCeiling{Limit: 5},
				Picks: map[string]uint64{"capacity_admit": 1}, LastHour: map[string]uint64{"capacity_admit": 1}},
			Set: &health.AdmissionSet{Limit: 5, Capacity: 5}, SetError: "fixture set read failure"}}
	pending, live := 2, 5
	learning := &health.LearningStatus{Publishing: true, LastPass: now, PendingReports: &pending, OldestPending: now.Add(-time.Hour), LiveClusters: &live}
	s.SetHealthProvider(learningStatusProvider{learning: learning, admissionStatusProvider: admissionStatusProvider{status: adm, statusFakeProvider: statusFakeProvider{
		wordpress:            map[string]health.WPVerificationCounts{"core": {Verified: 3, Unverified: 2, LastAttempt: now}},
		queues:               queues,
		bpfEnforcementActive: true,
		latestScan:           now.Add(-10 * time.Minute),
		baselineAt:           now.Add(-24 * time.Hour),
		automation: health.AutomationStatus{
			AutoResponseEnabled:           true,
			AutoResponseBlockIPs:          true,
			AutoResponseDryRun:            true,
			ProcessKillEnabled:            true,
			ProcessSignalError:            "fixture kernel probe failure",
			DryRunBlocks:                  3,
			ChallengeEnabled:              true,
			ChallengePending:              2,
			ChallengeMapError:             "fixture map write failure",
			FirewallEnabled:               true,
			FirewallStartupError:          "fixture apply failure",
			FirewallRulesLeft:             true,
			FirewallRulesLeftError:        "fixture table list failure",
			FirewallStateSetAside:         "/var/lib/csm/firewall/state.json.unreadable-20260512T100000Z",
			FirewallLedgerError:           "fixture ledger damage",
			FirewallJournalError:          "fixture journal write failure",
			FirewallCopyError:             "fixture copy write failure",
			FirewallJournalSetAside:       "/var/lib/csm/firewall/firewall.db.unreadable-20260512T100000Z",
			FirewallLocalPortLocks:        []int{8080},
			FirewallLocalPortLockUIDs:     map[int][]uint32{8080: {0, 33}},
			FirewallSMTPBlock:             &health.FirewallSMTPBlock{Ports: []int{25}, UIDs: []uint32{0}, IPv6: true},
			FirewallConfigDiffers:         true,
			FirewallRollbackPending:       true,
			FirewallRollbackSecondsRemain: 120,
			FirewallConfirmation:          &health.FirewallConfirmation{Deadline: now.Add(time.Minute), Error: "fixture confirmation"},
			LastAction: &health.AutomationAction{
				Check:     "auto_block",
				Message:   "AUTO-BLOCK: 203.0.113.5 blocked",
				Timestamp: now,
			},
		},
		update: health.UpdateInfo{
			LatestVersion: "3.0.1",
			Available:     true,
			Source:        "github",
			CheckedAt:     now,
		},
		attribution: &health.CorrelationAttribution{
			Current:          map[string]int{"db_rogue_admin": 2},
			Cumulative:       map[string]int{"db_rogue_admin": 7},
			ActiveSetUpdates: 3,
			Since:            now,
		},
	}}})

	uncovered := map[string][]string{"placement": {"/home"}}
	bpf.SetUncovered("placement", uncovered["placement"])
	t.Cleanup(func() { bpf.SetUncovered("placement", nil) })

	rec := httptest.NewRecorder()
	s.apiStatus(rec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))

	var raw map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	assertJSONKeys(t, raw, jsonStructKeys(reflect.TypeOf(health.Snapshot{})))
	var snapshot health.Snapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &snapshot); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(snapshot.BackendsUncovered, uncovered) {
		t.Fatalf("uncovered watch roots changed in API response: got %v want %v", snapshot.BackendsUncovered, uncovered)
	}
	if !reflect.DeepEqual(snapshot.Queues, queues) {
		t.Fatalf("queue evidence changed in API response: got %+v want %+v", snapshot.Queues, queues)
	}
	if got := snapshot.WordPressVerification["core"]; got.Verified != 3 || got.Unverified != 2 || !got.LastAttempt.Equal(now) {
		t.Fatalf("WordPress coverage changed in API response: %+v", got)
	}
	automation, ok := raw["automation"].(map[string]any)
	if !ok {
		t.Fatalf("automation payload = %T, want object", raw["automation"])
	}
	assertJSONKeys(t, automation, jsonStructKeys(reflect.TypeOf(health.AutomationStatus{})))
	attribution, ok := raw["correlation_attribution"].(map[string]any)
	if !ok {
		t.Fatalf("correlation_attribution payload = %T, want object", raw["correlation_attribution"])
	}
	assertJSONKeys(t, attribution, jsonStructKeys(reflect.TypeOf(health.CorrelationAttribution{})))
	admissionView, ok := raw["admission"].(map[string]any)
	if !ok {
		t.Fatalf("admission payload = %T, want object", raw["admission"])
	}
	assertJSONKeys(t, admissionView, jsonStructKeys(reflect.TypeOf(health.AdmissionStatus{})))
	owner, ok := admissionView["owner"].(map[string]any)
	if !ok {
		t.Fatalf("admission owner payload = %T, want object", admissionView["owner"])
	}
	assertJSONKeys(t, owner, jsonStructKeys(reflect.TypeOf(health.AdmissionOwner{})))
	verdictView, ok := owner["verdict"].(map[string]any)
	if !ok {
		t.Fatalf("admission verdict payload = %T, want object", owner["verdict"])
	}
	assertJSONKeys(t, verdictView, jsonStructKeys(reflect.TypeOf(health.AdmissionVerdict{})))
	dryRunView, ok := owner["dry_run"].(map[string]any)
	if !ok {
		t.Fatalf("admission dry_run payload = %T, want object", owner["dry_run"])
	}
	// Absent values are null, never missing keys.
	assertJSONKeys(t, dryRunView, jsonStructKeys(reflect.TypeOf(health.AdmissionDryRun{})))
	if dryRunView["forecast_error"] != nil || dryRunView["last_error_at"] != nil {
		t.Fatalf("absent forecast error = %v at %v, want null", dryRunView["forecast_error"], dryRunView["last_error_at"])
	}
	for key, typ := range map[string]reflect.Type{"occupancy": reflect.TypeOf(health.AdmissionDryRunOccupancy{}), "ceiling": reflect.TypeOf(health.AdmissionDryRunCeiling{})} {
		nested, ok := dryRunView[key].(map[string]any)
		if !ok {
			t.Fatalf("dry_run %s payload = %T, want object", key, dryRunView[key])
		}
		assertJSONKeys(t, nested, jsonStructKeys(typ))
	}
	setView, isObject := owner["set"].(map[string]any)
	if !isObject {
		t.Fatalf("admission set payload = %T, want object", owner["set"])
	}
	assertJSONKeys(t, setView, jsonStructKeys(reflect.TypeOf(health.AdmissionSet{})))
}

func TestAPICapabilitiesContract(t *testing.T) {
	s := &Server{version: "test"}
	rec := httptest.NewRecorder()
	s.apiCapabilities(rec, httptest.NewRequest(http.MethodGet, "/api/v1/capabilities", nil))

	var raw map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("unmarshal capabilities: %v", err)
	}
	assertJSONKeys(t, raw, []string{"capabilities", "version"})
}

func TestAPIComponentsContract(t *testing.T) {
	now := time.Now()
	s := componentsTestServer(t,
		map[string]bool{"fanotify": true},
		map[string]time.Time{"fanotify": now.Add(-5 * time.Minute)},
		[]alert.Finding{
			{Check: "webshell_realtime", Severity: alert.High, Message: "event", Timestamp: now},
		},
	)
	stub := s.provider.(*stubComponentsProvider)
	stub.upstream = map[string]health.UpstreamResult{
		"fanotify": {Fresh: false, LastActivity: now.Add(-2 * time.Hour), Reason: "no marks"},
	}

	rec := httptest.NewRecorder()
	s.apiComponents(rec, httptest.NewRequest(http.MethodGet, "/api/v1/components", nil))

	var raw []map[string]any
	decodeItems(t, rec.Body.Bytes(), &raw)
	if len(raw) != 1 {
		t.Fatalf("component rows = %d, want 1", len(raw))
	}
	assertJSONKeys(t, raw[0], jsonStructKeys(reflect.TypeOf(componentRow{})))
}

func TestAPIEmailGroupsContract(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	now := time.Now()
	s.store.AppendHistory([]alert.Finding{{
		Severity:  alert.Critical,
		Check:     "email_spam_outbreak",
		Message:   "spam",
		Mailbox:   "user@example.com",
		Domain:    "example.com",
		SourceIP:  "198.51.100.20",
		MsgIDs:    []string{"1AA", "1BB"},
		Timestamp: now,
	}})

	rec := httptest.NewRecorder()
	s.apiEmailGroups(rec, httptest.NewRequest(http.MethodGet, "/api/v1/email/groups", nil))

	var raw map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("unmarshal email groups: %v", err)
	}
	assertJSONKeys(t, raw, jsonStructKeys(reflect.TypeOf(emailGroupsResponse{})))
	groups, ok := raw["items"].([]any)
	if !ok {
		t.Fatalf("groups payload = %T, want array", raw["items"])
	}
	if len(groups) != 1 {
		t.Fatalf("groups = %d, want 1", len(groups))
	}
	group, ok := groups[0].(map[string]any)
	if !ok {
		t.Fatalf("group payload = %T, want object", groups[0])
	}
	assertJSONKeys(t, group, jsonStructKeys(reflect.TypeOf(emailGroup{})))
}

func TestAPIEmailForwardersContract(t *testing.T) {
	s := newTestServer(t, "tok")
	s.forwarderSource = fakeForwarderSource{fwds: []inventory.Forwarder{{
		Source: "sales@example.com",
		Domain: "example.com",
		Owner:  "siteuser",
		Destinations: []inventory.Destination{{
			Address:  "owner@gmail.com",
			Domain:   "gmail.com",
			Provider: inventory.ProviderGmail,
		}},
		ForwardOnly: true,
	}}}

	rec := httptest.NewRecorder()
	s.apiEmailForwarders(rec, httptest.NewRequest(http.MethodGet, "/api/v1/email/forwarders", nil))

	var raw map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("unmarshal email forwarders: %v", err)
	}
	assertJSONKeys(t, raw, jsonStructKeys(reflect.TypeOf(forwardersResponse{})))
	forwarders, ok := raw["items"].([]any)
	if !ok {
		t.Fatalf("forwarders payload = %T, want array", raw["items"])
	}
	if len(forwarders) != 1 {
		t.Fatalf("forwarders = %d, want 1", len(forwarders))
	}
	entry, ok := forwarders[0].(map[string]any)
	if !ok {
		t.Fatalf("forwarder payload = %T, want object", forwarders[0])
	}
	assertJSONKeys(t, entry, jsonStructKeys(reflect.TypeOf(forwarderEntry{})))
	destinations, ok := entry["destinations"].([]any)
	if !ok {
		t.Fatalf("destinations payload = %T, want array", entry["destinations"])
	}
	if len(destinations) != 1 {
		t.Fatalf("destinations = %d, want 1", len(destinations))
	}
	destination, ok := destinations[0].(map[string]any)
	if !ok {
		t.Fatalf("destination payload = %T, want object", destinations[0])
	}
	assertJSONKeys(t, destination, jsonStructKeys(reflect.TypeOf(forwarderDestination{})))
	summary, ok := raw["summary"].(map[string]any)
	if !ok {
		t.Fatalf("summary payload = %T, want object", raw["summary"])
	}
	assertJSONKeys(t, summary, jsonStructKeys(reflect.TypeOf(forwardersSummary{})))
}

func TestAPIModSecBlocksContract(t *testing.T) {
	s := newTestServerWithBbolt(t, "tok")
	sdb := store.Global()
	now := time.Now()
	if err := sdb.AppendHistory([]alert.Finding{
		modsecBlock("203.0.113.50", "example.com", "/wp-login.php", "9900113", now),
	}); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	s.apiModSecBlocks(rec, httptest.NewRequest(http.MethodGet, "/api/v1/modsec/blocks", nil))

	var raw []map[string]any
	decodeItems(t, rec.Body.Bytes(), &raw)
	if len(raw) != 1 {
		t.Fatalf("modsec rows = %d, want 1", len(raw))
	}
	assertJSONKeys(t, raw[0], jsonStructKeys(reflect.TypeOf(modsecBlockView{})))
	samples, ok := raw[0]["sample_events"].([]any)
	if !ok {
		t.Fatalf("sample_events payload = %T, want array", raw[0]["sample_events"])
	}
	if len(samples) != 1 {
		t.Fatalf("sample_events = %d, want 1", len(samples))
	}
	sample, ok := samples[0].(map[string]any)
	if !ok {
		t.Fatalf("sample payload = %T, want object", samples[0])
	}
	assertJSONKeys(t, sample, jsonStructKeys(reflect.TypeOf(modsecSampleEvent{})))
}

func jsonStructKeys(typ reflect.Type) []string {
	keys := make([]string, 0, typ.NumField())
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		if !field.IsExported() {
			continue
		}
		name := field.Tag.Get("json")
		if idx := strings.IndexByte(name, ','); idx >= 0 {
			name = name[:idx]
		}
		if name == "" {
			name = field.Name
		}
		if name == "-" {
			continue
		}
		keys = append(keys, name)
	}
	return keys
}

func assertJSONKeys(t *testing.T, raw map[string]any, keys []string) {
	t.Helper()
	for _, key := range keys {
		if _, ok := raw[key]; !ok {
			t.Errorf("JSON key %q missing from %#v", key, raw)
		}
	}
}

// learningStatusProvider adds the learner's status to the admission fixture.
type learningStatusProvider struct {
	admissionStatusProvider
	learning *health.LearningStatus
}

func (p learningStatusProvider) LearningStatus() *health.LearningStatus { return p.learning }

func (p learningStatusProvider) PHPShieldOff() []string {
	return []string{"/home/alice/public_html/.user.ini"}
}

func (p learningStatusProvider) IncompleteChecks() map[string]int {
	return map[string]int{"crontabs": 4}
}

func (p learningStatusProvider) UnreadSites() map[string][]string {
	return map[string][]string{"/home/alice/public_html": {"db_content"}}
}

// The checks that stay incomplete reach the status document by name.
func TestAPIStatusCarriesIncompleteChecks(t *testing.T) {
	s := &Server{cfg: capsTestCfg(), startTime: time.Now()}
	s.SetHealthProvider(learningStatusProvider{})
	rec := httptest.NewRecorder()
	s.apiStatus(rec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	var body struct {
		IncompleteChecks map[string]int      `json:"incomplete_checks"`
		UnreadSites      map[string][]string `json:"unread_sites"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK || len(body.IncompleteChecks) != 1 || body.IncompleteChecks["crontabs"] != 4 {
		t.Fatalf("status %d, incomplete_checks %v", rec.Code, body.IncompleteChecks)
	}
	if got := body.UnreadSites["/home/alice/public_html"]; len(got) != 1 || got[0] != "db_content" {
		t.Fatalf("unread_sites %v", body.UnreadSites)
	}
}

// Forecast replacement fields have stable names and survive the HTTP
// status path, including zero counters.
func TestAPIStatusCarriesForecastReplacements(t *testing.T) {
	for _, n := range []int{0, 1} {
		view := &health.AdmissionStatus{Owner: &health.AdmissionOwner{DryRun: &health.AdmissionDryRun{
			Occupancy: &health.AdmissionDryRunOccupancy{Actual: 3, ShadowOnly: 2, Replaced: n, Predicted: 5 - n},
			Picks:     map[string]uint64{"capacity_evict": uint64(n)}, LastHour: map[string]uint64{"capacity_evict": uint64(n)},
		}}}
		s := &Server{cfg: capsTestCfg(), startTime: time.Now()}
		s.SetHealthProvider(admissionStatusProvider{status: view})
		rec := httptest.NewRecorder()
		s.apiStatus(rec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
		var raw map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatal(err)
		}
		owner := raw["admission"].(map[string]any)["owner"].(map[string]any)
		dry := owner["dry_run"].(map[string]any)
		occ := dry["occupancy"].(map[string]any)
		if rec.Code != http.StatusOK || occ["replaced"] != float64(n) || occ["predicted"] != float64(5-n) {
			t.Fatalf("forecast replacement wire: status %d, occupancy %v", rec.Code, occ)
		}
		for _, key := range []string{"picks", "last_hour"} {
			if counts := dry[key].(map[string]any); counts["capacity_evict"] != float64(n) {
				t.Fatalf("forecast replacement wire %s: %v", key, counts)
			}
		}
	}
}

// Preview counters keep their documented JSON names, including zeros.
func TestAPIStatusCarriesPreviewReplacements(t *testing.T) {
	for _, n := range []uint64{0, 3} {
		view := &health.AdmissionStatus{Owner: &health.AdmissionOwner{PreviewReplacements: n, PreviewReplacementsLastHour: n / 3}}
		s := &Server{cfg: capsTestCfg(), startTime: time.Now()}
		s.SetHealthProvider(admissionStatusProvider{status: view})
		rec := httptest.NewRecorder()
		s.apiStatus(rec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
		var raw map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatal(err)
		}
		owner := raw["admission"].(map[string]any)["owner"].(map[string]any)
		if rec.Code != http.StatusOK || owner["preview_replacements"] != float64(n) || owner["preview_replacements_last_hour"] != float64(n/3) {
			t.Fatalf("preview replacement wire: status %d, owner %v", rec.Code, owner)
		}
	}
}

// Preview rotation counters and the forecast's shares keep their
// documented JSON names, including zeros.
func TestAPIStatusCarriesRotations(t *testing.T) {
	for _, n := range []int{0, 3} {
		view := &health.AdmissionStatus{Owner: &health.AdmissionOwner{PreviewRotations: uint64(n), PreviewRotationsLastHour: uint64(n / 3),
			DryRun: &health.AdmissionDryRun{Occupancy: &health.AdmissionDryRunOccupancy{Shares: health.AdmissionDryRunShares{
				General: health.AdmissionDryRunShare{Scopes: n, Share: 2 * n}, Reserved: health.AdmissionDryRunShare{Scopes: n / 3, Share: n}}}}}}
		s := &Server{cfg: capsTestCfg(), startTime: time.Now()}
		s.SetHealthProvider(admissionStatusProvider{status: view})
		rec := httptest.NewRecorder()
		s.apiStatus(rec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
		var raw map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatal(err)
		}
		object := func(parent map[string]any, key string) map[string]any {
			t.Helper()
			got, ok := parent[key].(map[string]any)
			if !ok {
				t.Fatalf("missing or non-object %s: %v", key, parent)
			}
			return got
		}
		owner := object(object(raw, "admission"), "owner")
		if rec.Code != http.StatusOK || owner["preview_rotations"] != float64(n) || owner["preview_rotations_last_hour"] != float64(n/3) {
			t.Fatalf("preview rotation wire: status %d, owner %v", rec.Code, owner)
		}
		dry := object(owner, "dry_run")
		shares := object(object(dry, "occupancy"), "shares")
		general, reserved := object(shares, "general"), object(shares, "reserved")
		if general["scopes"] != float64(n) || general["share"] != float64(2*n) || reserved["scopes"] != float64(n/3) || reserved["share"] != float64(n) {
			t.Fatalf("shares wire: %v", shares)
		}
		view.Owner.DryRun.Occupancy = nil
		rec = httptest.NewRecorder()
		s.apiStatus(rec, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
		raw = nil
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatal(err)
		}
		dry = object(object(object(raw, "admission"), "owner"), "dry_run")
		if value, present := dry["occupancy"]; !present || value != nil {
			t.Fatalf("unavailable occupancy must be present as null: %v", dry)
		}
	}
}
