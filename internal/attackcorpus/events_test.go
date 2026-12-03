package attackcorpus

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// localZone formats the local offset at the sample's time, so a line written
// with a zone means the same instant as a line written in local time.
func localZone() string {
	return time.Date(2026, 11, 30, 10, 0, 0, 0, time.Local).Format("-0700")
}

func at(clock string) time.Time {
	t, err := time.ParseInLocation(time.DateTime, "2026-11-30 "+clock, time.Local)
	if err != nil {
		panic(err)
	}
	return t
}

// eventFiles are the logs and spool files the event cases point at.
func eventFiles() map[string]string {
	return map[string]string{
		"secure.b64": "Nov 30 10:00:01 host sshd[812]: Failed password for root from 203.0.113.7 port 50000 ssh2\n" +
			"Nov 30 10:00:03 host sshd[812]: Failed password for root from 203.0.113.7 port 50002 ssh2\n",
		"exim.b64":    "2026-11-30 10:00:02 dovecot_login authenticator failed for (example.com) [203.0.113.7]:50001: 535 Incorrect authentication data\n",
		"maillog.b64": "Nov 30 10:00:02 host dovecot: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<a@example.com>, method=PLAIN, rip=203.0.113.7, lip=192.0.2.1\n",
		"session.b64": "[2026-11-30 10:00:04 " + localZone() + "] info [cpaneld] 203.0.113.7 NEW corpus:s1 address=203.0.113.7,app=cpaneld,creator=corpus,method=handle_form_login,path=form,possessed=0\n",
		"access.b64":  `203.0.113.7 - corpus [11/30/2026:10:00:05 ` + localZone() + `] "GET /cpsess0000000000/frontend/jupiter/index.html HTTP/1.1" 401 0 "-" "Mozilla/5.0" "s" "-" 2083` + "\n",
		"back.b64":    "Nov 30 10:00:05 host sshd[812]: one\nNov 30 10:00:04 host sshd[812]: two\n",
		"blank.b64":   "Nov 30 10:00:05 host sshd[812]: one\n\nNov 30 10:00:06 host sshd[812]: two\n",
		"nostamp.b64": "sshd[812]: Failed password for root from 203.0.113.7\n",
		"x-H.b64":     "1wXyZa-000001-AB-H\nheader text\n",
		"x-D.b64":     "1wXyZa-000001-AB-D\nbody text\n",
	}
}

func eventSample() Sample {
	return Sample{
		Name: caseName, Category: string(MailBruteforce), Kind: "malicious", Source: "synthetic",
		Description: "event loader test case",
		Events: []Event{
			{Source: SecureLog, B64: "secure.b64", Year: 2026},
			{Source: EximMainlog, B64: "exim.b64"},
			{Source: MailLog, B64: "maillog.b64", Year: 2026},
			{Source: CpanelSessionLog, B64: "session.b64"},
			{Source: CpanelAccessLog, B64: "access.b64"},
			{Source: EximSpool, At: at("10:00:00").Format(time.RFC3339), MessageID: "1wXyZa-000001-AB", Header: "x-H.b64", Data: "x-D.b64"},
		},
		Expect: map[Path]PathExpect{Events: {
			Findings: []ExpectedFinding{{Check: "mail_bruteforce", MinSeverity: "high"}},
			Incident: &IncidentExpect{Kind: "mailbox_bruteforce", MinSeverity: "high"},
		}},
	}
}

func writeEventSample(t *testing.T, root string, s Sample) {
	t.Helper()
	dir := filepath.Join(root, s.Category, s.Name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"sample.json": string(manifest)}
	for name, text := range eventFiles() {
		files[name] = base64.StdEncoding.EncodeToString([]byte(text))
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func loadEvents(t *testing.T, s Sample) (Sample, error) {
	t.Helper()
	root := t.TempDir()
	writeEventSample(t, root, s)
	samples, err := Load(root, "public")
	if err != nil {
		return Sample{}, err
	}
	return samples[0], nil
}

// Every stream is read at its own lines' times and merged into one replay:
// earlier first, and at one instant the stream listed first in the manifest.
func TestEventStepsMergeByTime(t *testing.T) {
	s, err := loadEvents(t, eventSample())
	if err != nil {
		t.Fatal(err)
	}
	steps, err := s.Steps()
	if err != nil {
		t.Fatal(err)
	}
	type step struct {
		source Source
		at     time.Time
		prefix string
	}
	want := []step{
		{EximSpool, at("10:00:00"), ""},
		{SecureLog, at("10:00:01"), "Nov 30 10:00:01"},
		{EximMainlog, at("10:00:02"), "2026-11-30 10:00:02"},
		{MailLog, at("10:00:02"), "Nov 30 10:00:02"},
		{SecureLog, at("10:00:03"), "Nov 30 10:00:03"},
		{CpanelSessionLog, at("10:00:04"), "[2026-11-30 10:00:04"},
		{CpanelAccessLog, at("10:00:05"), "203.0.113.7 - corpus"},
	}
	if len(steps) != len(want) {
		t.Fatalf("got %d steps, want %d: %+v", len(steps), len(want), steps)
	}
	for i, w := range want {
		got := steps[i]
		if got.Source != w.source || !got.At.Equal(w.at) || !strings.HasPrefix(got.Line, w.prefix) || strings.HasSuffix(got.Line, "\n") {
			t.Errorf("step %d = %s at %s %q, want %s at %s %q...", i, got.Source, got.At, got.Line, w.source, w.at, w.prefix)
		}
	}
	spool := steps[0]
	if spool.MessageID != "1wXyZa-000001-AB" || string(spool.Header) != "1wXyZa-000001-AB-H\nheader text\n" || string(spool.Data) != "1wXyZa-000001-AB-D\nbody text\n" {
		t.Errorf("spool step = %q %q %q", spool.MessageID, spool.Header, spool.Data)
	}
}

func TestLoadRejectsBadEventSamples(t *testing.T) {
	event := func(i int, edit func(*Event)) func(*Sample) {
		return func(s *Sample) { edit(&s.Events[i]) }
	}
	cases := []struct {
		name   string
		mutate func(*Sample)
		want   string
	}{
		{"files and events", func(s *Sample) { s.Files = []File{{Path: "public_html/a.php", B64: "secure.b64"}} }, "exclusive"},
		{"file category", func(s *Sample) { s.Category = string(Webshell) }, "event sample in file category"},
		{"unknown source", event(0, func(e *Event) { e.Source = "journal" }), "unknown source"},
		{"log without b64", event(0, func(e *Event) { e.B64 = "" }), "needs b64"},
		{"b64 outside the sample", event(0, func(e *Event) { e.B64 = "../secure.b64" }), "beside the manifest"},
		{"syslog without year", event(0, func(e *Event) { e.Year = 0 }), "need a year"},
		{"year where the line has one", event(1, func(e *Event) { e.Year = 2026 }), "only for lines without one"},
		{"line without a time", event(0, func(e *Event) { e.B64 = "nostamp.b64" }), "line 1"},
		{"lines going back in time", event(0, func(e *Event) { e.B64 = "back.b64" }), "back in time"},
		{"blank line", event(0, func(e *Event) { e.B64 = "blank.b64" }), "line 2"},
		{"log with spool fields", event(0, func(e *Event) { e.MessageID = "1wXyZa-000001-AB" }), "no spool fields"},
		{"spool without time", event(5, func(e *Event) { e.At = "" }), "needs at"},
		{"spool with a bad time", event(5, func(e *Event) { e.At = "2026-11-30 10:00" }), "needs at"},
		{"spool bad message id", event(5, func(e *Event) { e.MessageID = "../../etc" }), "needs an Exim message id"},
		{"spool without header", event(5, func(e *Event) { e.Header = "" }), "needs a header file"},
		{"spool with b64", event(5, func(e *Event) { e.B64 = "secure.b64" }), "no b64 or year"},
		{"duplicate message id", func(s *Sample) { s.Events = append(s.Events, s.Events[5]) }, "duplicate message id"},
		{"finding names a file", func(s *Sample) {
			s.Expect[Events] = PathExpect{
				Findings: []ExpectedFinding{{Check: "mail_bruteforce", File: "public_html/a.php", MinSeverity: "high"}},
				Incident: &IncidentExpect{Kind: "mailbox_bruteforce", MinSeverity: "high"},
			}
		}, "names no file"},
		{"findings without incident", func(s *Sample) {
			s.Expect[Events] = PathExpect{Findings: []ExpectedFinding{{Check: "mail_bruteforce", MinSeverity: "high"}}}
		}, "needs an incident or incident_gap"},
		{"remediation", func(s *Sample) {
			s.Expect[Events] = PathExpect{Findings: findings()[:0], Gap: "not read", Remediation: map[string]Remediation{"a": Untouched}}
		}, "expects no remediation"},
		{"file path expectation", func(s *Sample) { s.Expect[Realtime] = PathExpect{Gap: "not read"} }, "unknown path"},
		{"missing events expectation", func(s *Sample) { delete(s.Expect, Events) }, "missing expect for events"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := eventSample()
			s.Expect = map[Path]PathExpect{Events: s.Expect[Events]}
			tc.mutate(&s)
			_, err := loadEvents(t, s)
			wantErr(t, err, tc.want)
		})
	}
}

func TestLoadRejectsFileSampleInEventCategory(t *testing.T) {
	s := maliciousSample()
	s.Category = string(MailBruteforce)
	wantErr(t, loadOne(t, s), "file sample in event category")
}

func TestLoadRejectsBadIncidentExpectations(t *testing.T) {
	high := &IncidentExpect{Kind: "web_account_compromise", MinSeverity: "high"}
	cases := []struct {
		name string
		base func() Sample
		edit func(*PathExpect)
		want string
	}{
		{"unknown kind", maliciousSample, func(e *PathExpect) { e.Incident = &IncidentExpect{Kind: "takeover", MinSeverity: "high"} }, "unknown incident kind"},
		{"unknown severity", maliciousSample, func(e *PathExpect) { e.Incident = &IncidentExpect{Kind: "web_attack", MinSeverity: "info"} }, "unknown severity"},
		{"incident and gap", maliciousSample, func(e *PathExpect) { e.Incident, e.IncidentGap = high, "never forms" }, "exclusive"},
		{"blank incident gap", maliciousSample, func(e *PathExpect) { e.Incident, e.IncidentGap = nil, "  " }, "blank"},
		{"findings without incident", maliciousSample, func(e *PathExpect) { e.Incident = nil }, "needs an incident or incident_gap"},
		{"control with incident", controlSample, func(e *PathExpect) { e.Incident = high }, "a control expects no incident"},
		{"control with incident gap", controlSample, func(e *PathExpect) { e.IncidentGap = "never forms" }, "a control expects no incident"},
		{"finding gap with incident", maliciousSample, func(e *PathExpect) { e.Findings, e.Gap, e.Incident = nil, "misses it", high }, "a path with a gap expects no incident"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.base()
			e := s.Expect[Tier]
			tc.edit(&e)
			s.Expect[Tier] = e
			wantErr(t, loadOne(t, s), tc.want)
		})
	}
	for _, edit := range []func(*PathExpect){
		func(e *PathExpect) { e.Incident = high },
		func(e *PathExpect) {
			e.Incident, e.IncidentGap = nil, "one high test_check finding stays below the open threshold"
		},
	} {
		s := maliciousSample()
		e := s.Expect[Tier]
		edit(&e)
		s.Expect[Tier] = e
		if err := loadOne(t, s); err != nil {
			t.Fatalf("valid incident expectation rejected: %v", err)
		}
	}
}

func TestEventLineTimestampBoundaries(t *testing.T) {
	for _, tc := range []struct {
		source Source
		line   string
		year   int
	}{
		{MessagesLog, "Feb 29 10:00:00 host", 2025},
		{SecureLog, "Nov 30 10:00:000 host", 2026},
		{CpanelSessionLog, "unrelated [2026-11-30 10:00:00] info", 0},
		{CpanelSessionLog, "[2026-11-30 10:00:00 +1160] info", 0},
		{CpanelAccessLog, `192.0.2.1 - user [11/30/2026:10:00:00 +0000] "x [11/30/2026:11:00:00 +0000] "GET / HTTP/1.1" 200 1`, 0},
		{CpanelAccessLog, `192.0.2.1 - user [11/30/2026:10:00:00.123 +0000] "GET / HTTP/1.1" 200 1`, 0},
		{CpanelAccessLog, `192.0.2.1 - user payload "[11/30/2026:11:00:00 +0000]"`, 0},
	} {
		if _, ok := lineTime(tc.source, tc.line, tc.year, time.Local); ok {
			t.Errorf("%s accepted an invalid timestamp", tc.source)
		}
	}
}

func TestEventManifestDatesRFC3339Syslog(t *testing.T) {
	s := eventSample()
	s.Events = []Event{{Source: MailLog, B64: "maillog.b64"}}
	root := t.TempDir()
	writeEventSample(t, root, s)
	const stamp = "2026-11-30T10:00:01.123456+03:00"
	path := filepath.Join(root, s.Category, s.Name, "maillog.b64")
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString([]byte(stamp+" host message"))), 0o600); err != nil {
		t.Fatal(err)
	}
	samples, err := Load(root, "public")
	if err != nil {
		t.Fatal(err)
	}
	got, err := samples[0].Steps()
	want, _ := time.Parse(time.RFC3339Nano, stamp)
	if err != nil || len(got) != 1 || !got[0].At.Equal(want) {
		t.Fatal("incorrect syslog timestamp")
	}
}

func TestEventSpoolIdentity(t *testing.T) {
	for _, tc := range []struct {
		edit func(*Event)
		want string
	}{
		{func(e *Event) { e.MessageID = "1wXyZa-0000001-AB" }, "needs an Exim message id"},
		{func(e *Event) { e.MessageID = "1wXyZa-000002-AB" }, "spool -H does not match"},
		{func(e *Event) { e.Data = e.Header }, "spool -D does not match"},
		{func(e *Event) { e.At = "2026-11-30T11:00:00+24:00" }, "needs at"},
	} {
		s := eventSample()
		tc.edit(&s.Events[5])
		_, err := loadEvents(t, s)
		wantErr(t, err, tc.want)
	}
}

func TestEventErrorsWithholdInput(t *testing.T) {
	const marker = "untrusted-event-text"
	for _, event := range []Event{
		{Source: marker}, {Source: MailLog, B64: marker, Year: 2026},
		{Source: MailLog, B64: marker + ".b64", Year: 2026},
	} {
		s := eventSample()
		s.Events = []Event{event}
		_, err := loadEvents(t, s)
		if err == nil || strings.Contains(err.Error(), marker) {
			t.Fatal("expected a fixed event diagnostic")
		}
	}
}

func TestEventDuplicateExpectations(t *testing.T) {
	s := eventSample()
	e := s.Expect[Events]
	other := e.Findings[0]
	other.MinSeverity = "critical"
	e.Findings = append(e.Findings, other)
	s.Expect[Events] = e
	if _, err := loadEvents(t, s); err == nil {
		t.Error("accepted conflicting severities for one finding")
	}
}

func TestUndatedEventsRequireOneLocalInstant(t *testing.T) {
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		source    Source
		gap, fold string
	}{
		{SecureLog, "Mar  8 02:15:00 host", "Nov  1 01:15:00 host"},
		{EximMainlog, "2026-03-08 02:15:00 host", "2026-11-01 01:15:00 host"},
		{CpanelSessionLog, "[2026-03-08 02:15:00] host", "[2026-11-01 01:15:00] host"},
	} {
		for _, line := range []string{tc.gap, tc.fold} {
			if _, ok := lineTime(tc.source, line, 2026, loc); ok {
				t.Errorf("%s dated a missing or repeated local time", tc.source)
			}
		}
	}
	for _, stamp := range []string{"2026-11-01 01:15:00 -0400", "2026-11-01 01:15:00 -0500"} {
		want, err := time.Parse(time.DateTime+" -0700", stamp)
		if err != nil {
			t.Fatal(err)
		}
		for src, line := range map[Source]string{EximMainlog: stamp + " host", CpanelSessionLog: "[" + stamp + "] host"} {
			if got, ok := lineTime(src, line, 0, loc); !ok || !got.Equal(want) {
				t.Errorf("%s lost an explicit offset", src)
			}
		}
	}
}

func TestEventExpectationErrorsWithholdValues(t *testing.T) {
	const marker = "untrusted-expectation-text"
	for name, edit := range map[string]func(*PathExpect){
		"kind":              func(e *PathExpect) { e.Incident = &IncidentExpect{Kind: marker, MinSeverity: "high"} },
		"incident severity": func(e *PathExpect) { e.Incident = &IncidentExpect{Kind: "web_attack", MinSeverity: marker} },
		"finding severity":  func(e *PathExpect) { e.Findings[0].MinSeverity = marker },
		"finding file":      func(e *PathExpect) { e.Findings[0].File = marker; e.Findings[0].Check = "" },
	} {
		t.Run(name, func(t *testing.T) {
			s := eventSample()
			e := s.Expect[Events]
			edit(&e)
			s.Expect[Events] = e
			_, err := loadEvents(t, s)
			if err == nil || strings.Contains(err.Error(), marker) {
				t.Fatal("expected a diagnostic without manifest values")
			}
		})
	}
}
