package alert

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"slices"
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
		Observation:      Observation{Producer: "maillog", Stream: "f:1:2", Cursor: "9", ObservedAt: time.Unix(1_700_000_001, 0)},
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
		"producer":           "maillog",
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
