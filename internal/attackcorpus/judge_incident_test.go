package attackcorpus

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
)

const plantedHome = "/tmp/corpus-run/home/acct"

var judgeAt = time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)

func withIncident(s Sample, p Path, want *IncidentExpect, gap string) Sample {
	e := s.Expect[p]
	e.Incident, e.IncidentGap = want, gap
	s.Expect[p] = e
	return s
}

// shellFound is a critical web shell finding on the planted copy of fileA.
func shellFound() Outcome {
	o := realtimeOK()
	f := alert.Finding{Check: "test_check", Severity: alert.Critical, Message: "web shell", FilePath: plantedHome + "/" + fileA, Timestamp: judgeAt}
	o.Findings = []Observed{ObservedFrom(f, fileA)}
	o.AccountHome = plantedHome
	return o
}

// The incident half replays the path's findings with the planted account
// home read as a real one, so file findings key on the account.
func TestJudgeIncidentFormsOnAccount(t *testing.T) {
	s := withIncident(judgeSample(), Realtime, &IncidentExpect{Kind: "web_account_compromise", MinSeverity: "high"}, "")
	r := Judge(s, Realtime, shellFound())
	wantFailures(t, r)
	if len(r.Incidents) != 1 || r.Incidents[0] != (SeenIncident{Kind: "web_account_compromise", Severity: "CRITICAL"}) {
		t.Fatalf("incidents = %+v", r.Incidents)
	}

	unmapped := shellFound()
	unmapped.AccountHome = ""
	wantFailures(t, Judge(s, Realtime, unmapped), "missed: incident web_account_compromise")
}

func TestJudgeIncidentBelowMinimum(t *testing.T) {
	s := withIncident(judgeSample(), Realtime, &IncidentExpect{Kind: "web_account_compromise", MinSeverity: "critical"}, "")
	o := shellFound()
	o.Findings[0].Severity, o.Findings[0].Finding.Severity = alert.High, alert.High
	second := o.Findings[0]
	second.Finding.Timestamp = judgeAt.Add(time.Minute)
	o.Findings = append(o.Findings, second)
	wantFailures(t, Judge(s, Realtime, o), "severity: incident web_account_compromise is HIGH, want CRITICAL or above")
}

func TestJudgeIncidentGapClosed(t *testing.T) {
	s := withIncident(judgeSample(), Realtime, nil, "one finding never opens an incident")
	wantFailures(t, Judge(s, Realtime, shellFound()), "gap closed: incident web_account_compromise formed")
}

func TestJudgeControlIncidentIsFalsePositive(t *testing.T) {
	o := shellFound()
	o.Remediation = untouched()
	r := Judge(judgeControl(), Realtime, o)
	wantFailures(t, r, "false positive: test_check on "+fileA, "false positive: incident web_account_compromise")
}

// Findings at one instant are one dispatch batch, deduplicated before the
// correlator sees them, so a repeated finding is one sighting.
func TestJudgeIncidentDeduplicatesAnInstant(t *testing.T) {
	probe := func(at time.Time) Observed {
		return ObservedFrom(alert.Finding{Check: "mail_bruteforce", Severity: alert.High, Message: "IMAP brute force from 203.0.113.9", SourceIP: "203.0.113.9", Timestamp: at}, "")
	}
	s := eventJudgeSample()
	twice := Outcome{Findings: []Observed{probe(judgeAt), probe(judgeAt)}}
	if r := Judge(s, Events, twice); len(r.Incidents) != 0 {
		t.Errorf("one batch formed %+v, want no incident", r.Incidents)
	}
	apart := Outcome{Findings: []Observed{probe(judgeAt), probe(judgeAt.Add(time.Minute))}}
	if r := Judge(s, Events, apart); len(r.Incidents) != 1 || r.Incidents[0].Kind != "mailbox_bruteforce" {
		t.Errorf("two batches formed %+v, want one mailbox brute force", r.Incidents)
	}
}

// A driver that leaves a finding unstamped has it placed at the run's latest
// stamped instant, as one batch, never at the wall clock.
func TestJudgeIncidentStampsUnstampedFindings(t *testing.T) {
	s := withIncident(judgeSample(), Realtime, &IncidentExpect{Kind: "web_account_compromise", MinSeverity: "critical"}, "")
	o := shellFound()
	o.Findings[0].Finding.Timestamp = time.Time{}
	wantFailures(t, Judge(s, Realtime, o))
}

func eventJudgeSample() Sample {
	return Sample{
		Name: "event_case", Category: string(MailBruteforce), Kind: "malicious", Half: "public",
		Events: []Event{{Source: MailLog}},
		Expect: map[Path]PathExpect{Events: {Findings: []ExpectedFinding{{Check: "mail_bruteforce", MinSeverity: "high"}}}},
	}
}

func TestJudgeEventSample(t *testing.T) {
	found := Outcome{Findings: []Observed{ObservedFrom(alert.Finding{Check: "mail_bruteforce", Severity: alert.High, Timestamp: judgeAt}, "")}}
	wantFailures(t, Judge(eventJudgeSample(), Events, found))
	wantFailures(t, Judge(eventJudgeSample(), Events, Outcome{}), "missed: mail_bruteforce")

	control := eventJudgeSample()
	control.Kind, control.Expect = "control", map[Path]PathExpect{Events: {}}
	wantFailures(t, Judge(control, Events, found), "false positive: mail_bruteforce")

	gap := eventJudgeSample()
	gap.Expect = map[Path]PathExpect{Events: {Gap: "not read"}}
	wantFailures(t, Judge(gap, Events, found), "gap closed: mail_bruteforce")
}

// Reports name incidents by kind and severity only.
func TestReportListsIncidents(t *testing.T) {
	s := withIncident(judgeSample(), Realtime, &IncidentExpect{Kind: "web_account_compromise", MinSeverity: "high"}, "")
	r := Judge(s, Realtime, shellFound())
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"incidents":[{"kind":"web_account_compromise","severity":"CRITICAL"}]`) || strings.Contains(string(data), "web shell") {
		t.Errorf("result JSON = %s", data)
	}
	gap := Judge(withIncident(judgeSample(), Realtime, nil, "never forms"), Realtime, realtimeOK())
	if c := Summarize([]Result{gap})[Webshell]; c.IncidentGaps != 1 {
		t.Errorf("incident gaps = %d, want 1", c.IncidentGaps)
	}
}

func TestJudgeIncidentKeepsAttributedAccount(t *testing.T) {
	o := shellFound()
	first := o.Findings[0]
	first.Severity, first.Finding.Severity = alert.High, alert.High
	second := first
	second.Finding.Timestamp = judgeAt.Add(time.Minute)
	second.Finding.FilePath = "" // The scan driver attributed the file from its message.
	second.Finding.CPUser = "acct"
	s := withIncident(judgeSample(), Realtime, &IncidentExpect{Kind: "web_account_compromise", MinSeverity: "high"}, "")
	o.Findings = []Observed{first, second}
	wantFailures(t, Judge(s, Realtime, o))
	second.Finding.CPUser = ""
	o.Findings[1] = second
	wantFailures(t, Judge(s, Realtime, o))
}

func TestJudgeDistinctInstantsAcrossUnixNanoRange(t *testing.T) {
	o := shellFound()
	first := o.Findings[0]
	first.Finding.Timestamp = time.Unix(0, 0).UTC()
	second := first
	second.Finding.Timestamp = first.Finding.Timestamp.Add(1<<63 - 1).Add(1<<63 - 1).Add(2)
	o.Findings = []Observed{first, second}
	r := Judge(judgeSample(), Realtime, o)
	if len(r.Incidents) != 2 {
		t.Errorf("two distant dispatches formed %d incidents", len(r.Incidents))
	}
}

func TestFailedDriverCannotConfirmIncidentGap(t *testing.T) {
	s := withIncident(judgeSample(), Realtime, nil, "only one finding")
	r := Judge(s, Realtime, Outcome{Err: errors.New("incomplete")})
	c := Summarize([]Result{r})[Webshell]
	if c.IncidentGaps != 0 || c.Errors != 1 {
		t.Errorf("summary = %+v", c)
	}
}
