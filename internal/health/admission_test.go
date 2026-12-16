package health

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
)

type admissionFakeProvider struct {
	*fakeProvider
	status *AdmissionStatus
}

func TestBuildOwnsAdmissionSnapshot(t *testing.T) {
	status := &AdmissionStatus{
		CheckedAt: time.Unix(100, 0),
		Ledger: &admission.LedgerStatus{
			Queue:    admission.QueueStatus{Occupancy: []admission.QueueOccupancy{{Count: 1}}},
			Counters: admission.CountersStatus{Rows: []admission.CountRow{{N: 2}}},
			Outcomes: admission.OutcomesStatus{
				Hour:  []admission.OutcomeStatusRow{{N: 3}},
				Day:   []admission.OutcomeStatusRow{{N: 4}},
				Month: []admission.OutcomeStatusRow{{N: 5}},
			},
			Notices: admission.NoticesStatus{Records: []admission.NoticeStatusRow{{Count: 6}}},
		},
		Ingress: &admission.IngressHealth{Admitting: true},
		Owner:   &AdmissionOwner{CeilingSource: "default", Import: &AdmissionImport{Units: 7}, BlockEntries: []string{"scan", "incident"}, PreviewFlips: []string{"incident_7d", "long"}, PreviewEntries: []string{"netblock", "mail_subnet"}},
	}
	class, at := "timeout", time.Unix(50, 0).UTC()
	status.Owner.Verdict = &AdmissionVerdict{Pending: 8, LastError: &class, LastErrorAt: &at}
	status.Owner.Set = &AdmissionSet{Limit: 10, General: AdmissionDryRunPartition{Size: 8, Used: 1, Free: 7}}
	snapshot := Build(admissionFakeProvider{&fakeProvider{}, status}, "v", nil)
	before, err := json.Marshal(snapshot.Admission)
	if err != nil {
		t.Fatal(err)
	}
	status.CheckedAt = time.Unix(200, 0)
	status.Ingress.Admitting = false
	status.Ledger.Queue.Occupancy[0].Count++
	status.Ledger.Counters.Rows[0].N++
	status.Ledger.Outcomes.Hour[0].N++
	status.Ledger.Outcomes.Day[0].N++
	status.Ledger.Outcomes.Month[0].N++
	status.Ledger.Notices.Records[0].Count++
	status.Owner.CeilingSource = "configured"
	status.Owner.Import.Units++
	status.Owner.BlockEntries[0] = "central"
	status.Owner.PreviewFlips[0] = "central_day"
	status.Owner.PreviewEntries[0] = "asn_crawl"
	status.Owner.Set.General.Used++
	status.Owner.Verdict.Pending++
	*status.Owner.Verdict.LastError = "transport"
	*status.Owner.Verdict.LastErrorAt = time.Unix(60, 0)
	after, err := json.Marshal(snapshot.Admission)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("provider mutation changed a published snapshot: before=%s after=%s", before, after)
	}
}

func (f admissionFakeProvider) AdmissionStatus() *AdmissionStatus { return f.status }

// The admission view reaches the snapshot only from a provider that owns an
// admission ledger; without one the field stays nil and its JSON key is
// left out, so status output is unchanged.
func TestBuildCarriesAdmissionOnlyFromAnOwner(t *testing.T) {
	plain := Build(&fakeProvider{}, "v", nil)
	if plain.Admission != nil {
		t.Fatal("a provider without a ledger reported admission")
	}
	data, err := json.Marshal(plain)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"admission"`) {
		t.Fatalf("nil admission published: %s", data)
	}
	want := &AdmissionStatus{
		CheckedAt: time.Date(2026, 9, 28, 12, 0, 0, 0, time.UTC),
		Ledger:    &admission.LedgerStatus{Queue: admission.QueueStatus{Queued: 2}},
		Ingress:   &admission.IngressHealth{Admitting: true},
	}
	owned := Build(admissionFakeProvider{&fakeProvider{}, want}, "v", nil)
	if owned.Admission == nil || owned.Admission.Ledger.Queue.Queued != 2 || !owned.Admission.Ingress.Admitting {
		t.Fatalf("admission = %+v", owned.Admission)
	}
	if data, err = json.Marshal(owned); err != nil || !strings.Contains(string(data), `"admission":{"checked_at"`) {
		t.Fatalf("owned snapshot: %s, %v", data, err)
	}
}

// The dry-run object is an immutable copy. Mutating the
// provider's collections, pointers and counters after a build changes no
// published snapshot.
func TestBuildOwnsTheDryRunObject(t *testing.T) {
	id, reason, code := "0123456789abcdef0123456789abcdef", "startup", "engine_unavailable"
	since, at := time.Unix(10, 0).UTC(), time.Unix(20, 0).UTC()
	status := &AdmissionStatus{CheckedAt: time.Unix(100, 0), Owner: &AdmissionOwner{DryRun: &AdmissionDryRun{
		Active: true, SessionID: &id, Since: &since, ResetReason: &reason,
		ModelledKinds: []string{"block_ip"}, PredictionScope: "ceiling_and_temporary_capacity",
		Occupancy: &AdmissionDryRunOccupancy{Actual: 8, ShadowOnly: 2, Predicted: 10, Limit: 10},
		Ceiling:   &AdmissionDryRunCeiling{Limit: 5, GeneralUsed: 1},
		Picks:     map[string]uint64{"capacity_admit": 2}, LastHour: map[string]uint64{"capacity_admit": 1},
		ForecastError: &code, LastErrorAt: &at,
	}}}
	snapshot := Build(admissionFakeProvider{&fakeProvider{}, status}, "v", nil)
	before, err := json.Marshal(snapshot.Admission)
	if err != nil {
		t.Fatal(err)
	}
	d := status.Owner.DryRun
	*d.SessionID, *d.Since, *d.ResetReason = "fedcba9876543210fedcba9876543210", time.Unix(11, 0), "mode_change"
	d.ModelledKinds[0] = "promote"
	d.Occupancy.Actual++
	d.Ceiling.GeneralUsed++
	d.Picks["capacity_admit"]++
	d.LastHour["set_full"] = 4
	*d.ForecastError, *d.LastErrorAt = "clock_degraded", time.Unix(21, 0)
	d.ExamplesLost++
	after, err := json.Marshal(snapshot.Admission)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("provider mutation changed a published snapshot: before=%s after=%s", before, after)
	}
}

// The owner names its preview flips under preview_flips and leaves the key
// out when it names none.
func TestAdmissionOwnerPreviewFlipsJSON(t *testing.T) {
	data, err := json.Marshal(AdmissionOwner{PreviewFlips: []string{"central_day", "mail_login_spray"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"preview_flips":["central_day","mail_login_spray"]`) {
		t.Fatalf("owner JSON = %s", data)
	}
	var back AdmissionOwner
	if err = json.Unmarshal(data, &back); err != nil || !reflect.DeepEqual(back.PreviewFlips, []string{"central_day", "mail_login_spray"}) {
		t.Fatalf("round trip = %q, %v", back.PreviewFlips, err)
	}
	if data, err = json.Marshal(AdmissionOwner{}); err != nil || strings.Contains(string(data), "preview_flips") {
		t.Fatalf("empty owner JSON = %s, %v", data, err)
	}
}

// The owner names its previewed range entries under preview_entries and
// leaves the key out when it names none.
func TestAdmissionOwnerPreviewEntriesJSON(t *testing.T) {
	data, err := json.Marshal(AdmissionOwner{PreviewEntries: []string{"netblock", "mail_subnet"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"preview_entries":["netblock","mail_subnet"]`) {
		t.Fatalf("owner JSON = %s", data)
	}
	var back AdmissionOwner
	if err = json.Unmarshal(data, &back); err != nil || !reflect.DeepEqual(back.PreviewEntries, []string{"netblock", "mail_subnet"}) {
		t.Fatalf("round trip = %q, %v", back.PreviewEntries, err)
	}
	if data, err = json.Marshal(AdmissionOwner{}); err != nil || strings.Contains(string(data), "preview_entries") {
		t.Fatalf("empty owner JSON = %s, %v", data, err)
	}
}
