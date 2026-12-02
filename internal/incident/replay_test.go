package incident_test

import (
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/incident"
	"github.com/pidginhost/csm/internal/threatintel"
)

var replayStart = time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)

func bruteForceRow(ip string, at time.Duration) alert.AuditEvent {
	return alert.NewAuditEvent("host.example", alert.Finding{
		Check: "mail_bruteforce", Severity: alert.High, Message: "IMAP brute force from " + ip,
		SourceIP: ip, Timestamp: replayStart.Add(at),
	})
}

func replayKinds(incidents []incident.Incident) []incident.Kind {
	var out []incident.Kind
	for _, inc := range incidents {
		out = append(out, inc.Kind)
	}
	slices.Sort(out)
	return out
}

// The correlator's merge window runs on the recorded times, not on when the
// replay runs: sightings twenty minutes apart stay apart, a minute apart join.
func TestReplayCorrelatesOnRowTimes(t *testing.T) {
	apart, err := incident.Replay(&config.Config{}, []alert.AuditEvent{
		bruteForceRow("203.0.113.5", 0), bruteForceRow("203.0.113.5", 20*time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(apart) != 0 {
		t.Fatalf("sightings 20 minutes apart formed %v, want none", replayKinds(apart))
	}

	near, err := incident.Replay(&config.Config{}, []alert.AuditEvent{
		bruteForceRow("203.0.113.5", 0), bruteForceRow("203.0.113.5", time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(near) != 1 || near[0].Kind != incident.KindMailboxBruteforce {
		t.Fatalf("sightings a minute apart formed %v, want one mailbox brute force", replayKinds(near))
	}
	if !near[0].CreatedAt.Equal(replayStart) || !near[0].UpdatedAt.Equal(replayStart.Add(time.Minute)) {
		t.Errorf("incident spans %s to %s, want the rows' times %s to %s", near[0].CreatedAt, near[0].UpdatedAt, replayStart, replayStart.Add(time.Minute))
	}
}

// A stream is replayed in time order whatever order its rows arrive in.
func TestReplayFeedsRowsInTimeOrder(t *testing.T) {
	rows := []alert.AuditEvent{
		bruteForceRow("203.0.113.5", 0),
		bruteForceRow("203.0.113.5", 20*time.Minute),
		bruteForceRow("203.0.113.5", 21*time.Minute),
	}
	want, err := incident.Replay(&config.Config{}, rows)
	if err != nil {
		t.Fatal(err)
	}
	if len(want) != 1 || !want[0].CreatedAt.Equal(replayStart.Add(20*time.Minute)) {
		t.Fatalf("ordered replay = %+v, want one incident from the second row", want)
	}
	reversed := slices.Clone(rows)
	slices.Reverse(reversed)
	before := slices.Clone(reversed)
	got, err := incident.Replay(&config.Config{}, reversed)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Kind != want[0].Kind || !got[0].CreatedAt.Equal(want[0].CreatedAt) || !reflect.DeepEqual(got[0].CorrelationKey, want[0].CorrelationKey) {
		t.Errorf("reversed replay = %+v, want %+v", got, want)
	}
	if !reflect.DeepEqual(reversed, before) {
		t.Error("replay reordered the caller's rows")
	}
}

// One source failing logins on many mailboxes is a credential spray when the
// config turns spray suppression on, as the daemon reads it.
func TestReplayAppliesConfiguredSpraySuppression(t *testing.T) {
	var rows []alert.AuditEvent
	for i, mailbox := range []string{"a@example.com", "b@example.com", "c@example.com", "d@example.com"} {
		rows = append(rows, alert.NewAuditEvent("", alert.Finding{
			Check: "email_auth_failure_realtime", Severity: alert.High, Message: "SMTP auth failure",
			SourceIP: "203.0.113.9", Mailbox: mailbox, Timestamp: replayStart.Add(time.Duration(i) * time.Second),
		}))
	}
	cfg := &config.Config{}
	cfg.Incidents.SpraySuppression.Enabled = true
	cfg.Incidents.SpraySuppression.DistinctMailboxes = 3
	on, err := incident.Replay(cfg, rows)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(replayKinds(on), incident.KindCredentialSpray) {
		t.Errorf("spray suppression on formed %v, want a credential spray", replayKinds(on))
	}
	cfg.Incidents.SpraySuppression.Enabled = false
	off, err := incident.Replay(cfg, rows)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(replayKinds(off), incident.KindCredentialSpray) {
		t.Errorf("spray suppression off formed %v, want no credential spray", replayKinds(off))
	}
}

// A row without a time cannot be placed in the stream, and a row with a
// severity CSM never writes is not a finding CSM raised.
func TestReplayRejectsUnusableRows(t *testing.T) {
	unstamped := bruteForceRow("203.0.113.5", 0)
	unstamped.Timestamp = time.Time{}
	unknown := bruteForceRow("203.0.113.5", 0)
	unknown.Severity = "INFO"
	for name, row := range map[string]alert.AuditEvent{"unstamped": unstamped, "unknown severity": unknown} {
		if _, err := incident.Replay(&config.Config{}, []alert.AuditEvent{row}); err == nil {
			t.Errorf("%s row accepted", name)
		}
	}
}

func TestReplayConfiguredWhitelist(t *testing.T) {
	cfg := &config.Config{}
	cfg.Reputation.Whitelist = []string{"::ffff:203.0.113.5"}
	rows := []alert.AuditEvent{bruteForceRow("203.0.113.5", 0), bruteForceRow("203.0.113.5", time.Minute)}
	got, err := incident.Replay(cfg, rows)
	if err != nil || len(got) != 0 {
		t.Fatalf("whitelisted sightings formed %d incidents, error %v", len(got), err)
	}
}

func TestReplayAcrossUnixNanoLimit(t *testing.T) {
	early := bruteForceRow("203.0.113.5", 0)
	early.Timestamp = time.Unix(0, 1<<63-1).UTC()
	late := early
	late.Timestamp = early.Timestamp.Add(time.Minute)
	got, err := incident.Replay(&config.Config{}, []alert.AuditEvent{late, early})
	if err != nil || len(got) != 1 || !got[0].CreatedAt.Equal(early.Timestamp) || !got[0].UpdatedAt.Equal(late.Timestamp) {
		t.Fatalf("incident did not span the two rows in time order, error %v", err)
	}
}

func TestReplayErrorWithholdsRowContent(t *testing.T) {
	row := bruteForceRow("203.0.113.5", 0)
	row.FindingID = "untrusted-row-text"
	row.Timestamp = time.Time{}
	if _, err := incident.Replay(&config.Config{}, []alert.AuditEvent{row}); err == nil || strings.Contains(err.Error(), row.FindingID) {
		t.Fatal("expected an error without row content")
	}
}

func TestReplayWithoutConfig(t *testing.T) {
	rows := []alert.AuditEvent{bruteForceRow("203.0.113.5", 0), bruteForceRow("203.0.113.5", time.Minute)}
	got, err := incident.Replay(nil, rows)
	if err != nil || len(got) != 1 || got[0].Kind != incident.KindMailboxBruteforce {
		t.Fatal("missing default correlation without config")
	}
}

func TestReplayCrawlerExemption(t *testing.T) {
	_, subnet, err := net.ParseCIDR("203.0.113.0/28")
	if err != nil {
		t.Fatal(err)
	}
	old := threatintel.FetchedRangesSnapshot()
	t.Cleanup(func() { threatintel.PublishFetchedRanges(old) })
	threatintel.PublishFetchedRanges(map[string][]*net.IPNet{"googlebot": {subnet}})
	rows := []alert.AuditEvent{
		bruteForceRow("203.0.113.5", 0), bruteForceRow("203.0.113.5", time.Minute),
		bruteForceRow("203.0.113.20", 0), bruteForceRow("203.0.113.20", time.Minute),
	}
	got, err := incident.Replay(&config.Config{}, rows)
	if err != nil || len(got) != 1 || got[0].CorrelationKey == nil || got[0].CorrelationKey.RemoteIP != "203.0.113.20" {
		t.Fatal("only the unlisted address should form an incident")
	}
}
