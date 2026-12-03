package alert

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/processctx"
)

// incidentInputs is a finding carrying every field incident correlation
// reads, so a recorded row can rebuild what the correlator saw.
func incidentInputs() Finding {
	return Finding{
		Severity:         High,
		Check:            "mail_account_spray",
		Message:          "one address tried many mailboxes",
		Details:          "attempts: 12",
		Context:          "background",
		FilePath:         "/home/acct/public_html/x.php",
		TenantID:         "acct",
		Domain:           "example.com",
		Mailbox:          "user@example.com",
		Process:          &processctx.ProcessContext{PID: 42, UID: 1001, Account: "acct"},
		CIDRs:            []string{"203.0.113.0/24"},
		SourceIP:         "203.0.113.7",
		CPUser:           "acct",
		SprayTargets:     []string{"a@example.com", "b@example.com"},
		MailLoginFailure: true,
		Observation:      Observation{Producer: "mail_log", Stream: "f:1:2", Cursor: "9", ObservedAt: time.Unix(1_700_000_001, 0)},
		Timestamp:        time.Unix(1_700_000_000, 0).UTC(),
	}
}

// The audit row records the incident inputs, and a row read back from the
// JSONL file rebuilds them: the recorded stream is enough to replay incidents.
func TestAuditRowRebuildsIncidentInputs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	sink := mustNewJSONLSink(t, path)
	want := incidentInputs()
	if err := sink.Emit(NewAuditEvent("host.example", want)); err != nil {
		t.Fatal(err)
	}
	rows := readJSONLines(t, path)
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(rows))
	}
	for key, value := range map[string]any{
		"source_ip":          "203.0.113.7",
		"cp_user":            "acct",
		"spray_targets":      []any{"a@example.com", "b@example.com"},
		"mail_login_failure": true,
		"producer":           "mail_log",
	} {
		if !reflect.DeepEqual(rows[0][key], value) {
			t.Errorf("row %s = %v, want %v", key, rows[0][key], value)
		}
	}

	raw, err := json.Marshal(rows[0])
	if err != nil {
		t.Fatal(err)
	}
	var ev AuditEvent
	if err = json.Unmarshal(raw, &ev); err != nil {
		t.Fatal(err)
	}
	got, err := ev.Finding()
	if err != nil {
		t.Fatal(err)
	}
	// Only the producer of an observation is recorded; its position is
	// local to the reader that saw the line.
	want.Observation = Observation{Producer: want.Observation.Producer}
	want.recordedID = ev.FindingID
	if !reflect.DeepEqual(got, want) {
		t.Errorf("rebuilt finding = %+v\nwant %+v", got, want)
	}
}

// A finding without the incident inputs adds no keys, so rows from address
// free checks look as they did.
func TestAuditRowOmitsAbsentIncidentInputs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	sink := mustNewJSONLSink(t, path)
	if err := sink.Emit(NewAuditEvent("host.example", Finding{Check: "webshell", Severity: Critical, Timestamp: time.Unix(1_700_000_000, 0)})); err != nil {
		t.Fatal(err)
	}
	row := readJSONLines(t, path)[0]
	for _, key := range []string{"source_ip", "cp_user", "spray_targets", "mail_login_failure", "producer"} {
		if _, present := row[key]; present {
			t.Errorf("row carries %s for a finding without it", key)
		}
	}
}

// A row whose severity is not one CSM writes is not a finding CSM raised.
func TestAuditRowFindingRejectsUnknownSeverity(t *testing.T) {
	for _, sev := range []string{"", "UNKNOWN", "high", "INFO"} {
		ev := NewAuditEvent("", Finding{Check: "webshell", Timestamp: time.Unix(1_700_000_000, 0)})
		ev.Severity = sev
		if _, err := ev.Finding(); err == nil {
			t.Errorf("severity %q accepted", sev)
		}
	}
	for _, sev := range []Severity{Warning, High, Critical} {
		got, err := NewAuditEvent("", Finding{Check: "webshell", Severity: sev}).Finding()
		if err != nil || got.Severity != sev {
			t.Errorf("severity %s round trip = %s, %v", sev, got.Severity, err)
		}
	}
}

// Spray targets are copied, so a recorded row never aliases the finding.
func TestAuditRowCopiesSprayTargets(t *testing.T) {
	f := incidentInputs()
	ev := NewAuditEvent("", f)
	f.SprayTargets[0] = "changed@example.com"
	if !slices.Equal(ev.SprayTargets, []string{"a@example.com", "b@example.com"}) {
		t.Errorf("row spray targets alias the finding: %v", ev.SprayTargets)
	}
}

func TestAuditReceiptsKeepIncidentInputs(t *testing.T) {
	isolateAuditManager(t)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	cfg := cfgWithJSONLAudit(t, path)
	rows := []Finding{
		{}, {CPUser: "alice"}, {SprayTargets: []string{"alice"}},
		{MailLoginFailure: true}, {Observation: Observation{Producer: "mail_log"}},
		{CIDRs: []string{"203.0.113.0/24"}},
	}
	for i := range rows {
		rows[i].Check = "mail_bruteforce"
		rows[i].Timestamp = time.Unix(100, 0)
	}
	for range 2 {
		emitAuditWithSources(cfg, nil, rows)
	}
	if got := len(readJSONLines(t, path)); got != len(rows) {
		t.Fatalf("wrote %d distinct observations, want %d", got, len(rows))
	}
}

func TestAuditSprayTargetsUseLogRedaction(t *testing.T) {
	f := Finding{SprayTargets: []string{"token=example", "alice"}}
	row := NewAuditEvent("", f)
	if !slices.Equal(row.SprayTargets, []string{"token=[REDACTED]", "alice"}) || f.SprayTargets[0] != "token=example" {
		t.Error("audit target redaction failed to protect the log or mutated the input")
	}
}

func TestRebuiltFindingKeepsRecordedID(t *testing.T) {
	f := Finding{Severity: High, Check: "mail_bruteforce", Message: "token=example"}
	row := NewAuditEvent("", f)
	if f.Message == row.Message {
		t.Fatal("fixture needs a redacted message")
	}
	for _, id := range []string{row.FindingID, "fid-recorded"} {
		row.FindingID = id
		rebuilt, err := row.Finding()
		if err != nil {
			t.Fatal(err)
		}
		if got := FindingID(rebuilt); got != id {
			t.Errorf("rebuilt ID = %q, want recorded ID %q", got, id)
		}
	}
}

func TestAuditRowRejectsUnsupportedSchema(t *testing.T) {
	for _, version := range []int{0, AuditSchemaVersion + 1} {
		if _, err := (AuditEvent{V: version, Severity: "HIGH"}).Finding(); err == nil {
			t.Errorf("accepted audit version %d", version)
		}
	}
	row := AuditEvent{V: AuditSchemaVersion, Severity: "private-label", FindingID: "private-id"}
	if _, err := row.Finding(); err == nil || strings.Contains(err.Error(), "private") {
		t.Error("invalid audit metadata must produce a fixed diagnostic")
	}
}
