package checks

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/maillog"
)

// sshJournalCursor is an encoded journal cursor, as the journal reader names
// an entry.
const sshJournalCursor = "jc1:00112233445566778899aabbccddeeff"

// sshJournalLogin is a journal entry recording a login of ip, as journald
// stored it from a process in unit running as uid.
func sshJournalLogin(unit, uid, transport, ip string, at time.Time) maillog.Line {
	return maillog.JournalLine(map[string]string{
		"MESSAGE":           "Accepted publickey for root from " + ip + " port 51000 ssh2",
		"SYSLOG_IDENTIFIER": "sshd", "_PID": "4242",
		"_SYSTEMD_UNIT": unit, "_UID": uid, "_TRANSPORT": transport,
	}, maillog.Position{Stream: "journal", Cursor: sshJournalCursor, ObservedAt: at})
}

// withSSHJournal reads SSH logins from entries, as the daemon does where
// syslog goes through journald; err is the read's error.
func withSSHJournal(t *testing.T, err error, entries ...maillog.Line) {
	t.Helper()
	previous := sshJournalTail
	t.Cleanup(func() { sshJournalTail = previous; SetSSHLoginsFromJournal(false) })
	SetSSHLoginsFromJournal(true)
	sshJournalTail = func(int) ([]maillog.Line, error) { return slices.Clone(entries), err }
}

// Where sshd logs to the journal, a listed address seen only in an SSH login
// is a sighting sshd itself recorded: its finding names the journal entry,
// mints, and the address is blocked.
func TestReputationSSHJournalLoginIsBlocked(t *testing.T) {
	at := time.Now().Add(-10 * time.Minute).Truncate(time.Microsecond)
	cfg := listIPs(t, "203.0.113.70")
	sightingLogs(t, map[string]string{})
	withSSHJournal(t, nil, sshJournalLogin("sshd.service", "0", "syslog", "203.0.113.70", at))
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.BlockIPs = true
	setAutoResponseLive(cfg)
	blocker := &recordingIPBlocker{}
	previous := getIPBlocker()
	SetIPBlocker(blocker)
	t.Cleanup(func() { SetIPBlocker(previous) })

	findings := CheckIPReputation(context.Background(), cfg, nil)
	f := reputationFindingFor(t, findings, "203.0.113.70")
	o := f.Observation
	if f.Severity != alert.Critical || f.Attribution != admission.AttributionDerived || o.Producer != string(checkpolicy.ProducerReputationScan) ||
		o.Stream != "journal" || o.Cursor != sshJournalCursor || !o.ObservedAt.Equal(at) {
		t.Fatalf("finding %s read as %s named %+v, want a Critical derived sighting of the journal entry at %v", f.Severity, f.Attribution, o, at)
	}
	if _, _, err := mintScanFinding(t, f); err != nil {
		t.Fatalf("mint: %v", err)
	}
	AutoBlockIPs(cfg, findings)
	if !slices.Equal(blocker.blocked, []string{"203.0.113.70"}) {
		t.Fatalf("blocked = %v, want the journal-sighted address", blocker.blocked)
	}
}

// A customer login on the same address does not excuse a trusted SSH sighting.
func TestReputationCustomerLoginKeepsSSHJournalSighting(t *testing.T) {
	const ip = "203.0.113.70"
	cfg := listIPs(t, ip)
	sightingLogs(t, nil)
	withSSHJournal(t, nil, sshJournalLogin("sshd.service", "0", "syslog", ip, time.Now().Add(-time.Minute)))
	SetTrustedMailLoginLookup(func(addr string, _ time.Time) bool { return addr == ip })
	t.Cleanup(func() { SetTrustedMailLoginLookup(nil) })

	f := reputationFindingFor(t, CheckIPReputation(context.Background(), cfg, nil), ip)
	if f.Severity != alert.Critical || f.Observation.Cursor != sshJournalCursor {
		t.Fatalf("expected a Critical finding with the SSH journal cursor, got %+v", f)
	}
}

// Only an entry sshd's own root process wrote in its unit is a login: a
// user's process inside the unit, another unit's root process, or an output
// stream that a child can inherit names no one who connected.
func TestReputationSSHJournalTrustsOnlySSHDsRootEntries(t *testing.T) {
	at := time.Now().Add(-10 * time.Minute).Truncate(time.Microsecond)
	for name, tc := range map[string]struct {
		unit, uid, transport string
		sighting             bool
	}{
		"sshd root":                {"sshd.service", "0", "syslog", true},
		"debian unit":              {"ssh.service", "0", "syslog", true},
		"socket-activated":         {"sshd@3-192.0.2.1:22-203.0.113.71:51000.service", "0", "syslog", true},
		"user shell in sshd":       {"sshd.service", "1000", "syslog", false},
		"another unit's root":      {"cron.service", "0", "syslog", false},
		"inherited output stream":  {"sshd.service", "0", "stdout", false},
		"user socket-activated":    {"sshd@3-192.0.2.1:22-203.0.113.71:51000.service", "1000", "syslog", false},
		"lookalike instance unit":  {"sshd-x.service", "0", "syslog", false},
		"entry without its sender": {"", "0", "syslog", false},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := listIPs(t, "203.0.113.71")
			sightingLogs(t, map[string]string{})
			withSSHJournal(t, nil, sshJournalLogin(tc.unit, tc.uid, tc.transport, "203.0.113.71", at))
			var got []alert.Finding
			for _, f := range CheckIPReputation(context.Background(), cfg, nil) {
				if f.Check == "ip_reputation" && f.SourceIP == "203.0.113.71" {
					got = append(got, f)
				}
			}
			if tc.sighting != (len(got) == 1) || len(got) > 1 {
				t.Fatalf("reputation findings %+v, want sighting %v", got, tc.sighting)
			}
		})
	}
}

// Where SSH logins come from the journal, the auth log file nominates no
// address: sshd's lines there are copies of its journal entries, and any
// local user can add one.
func TestReputationSSHSightingsFollowTheJournal(t *testing.T) {
	at := time.Now().Add(-10 * time.Minute).Truncate(time.Second)
	for _, journal := range []bool{false, true} {
		cfg := listIPs(t, "203.0.113.72")
		sightingLogs(t, map[string]string{"/var/log/secure": sightingLines("203.0.113.72", at)["SSH login"] + "\n"})
		if journal {
			withSSHJournal(t, nil)
		}
		var nominated bool
		for _, f := range CheckIPReputation(context.Background(), cfg, nil) {
			nominated = nominated || f.Check == "ip_reputation" && f.SourceIP == "203.0.113.72"
		}
		if nominated == journal {
			t.Errorf("journal=%v: auth log file line nominated the address: %v", journal, nominated)
		}
	}
}

// A journal read that fails part way still reports the logins it read.
func TestReputationSSHJournalKeepsEntriesReadBeforeAnError(t *testing.T) {
	at := time.Now().Add(-10 * time.Minute).Truncate(time.Microsecond)
	cfg := listIPs(t, "203.0.113.73")
	sightingLogs(t, map[string]string{})
	withSSHJournal(t, errors.New("journal file corrupted"), sshJournalLogin("sshd.service", "0", "syslog", "203.0.113.73", at))
	f := reputationFindingFor(t, CheckIPReputation(context.Background(), cfg, nil), "203.0.113.73")
	if f.Observation.Cursor != sshJournalCursor {
		t.Fatalf("finding named %+v, want the journal entry read before the error", f.Observation)
	}
}

func TestReputationIsIncompleteWithoutTheSSHJournal(t *testing.T) {
	cfg := listIPs(t, "203.0.113.70")
	sightingLogs(t, map[string]string{})
	for _, failure := range []error{nil, errors.New("journal read failed")} {
		withSSHJournal(t, failure)
		ctx, collector := withIncompleteCheckCollector(context.Background())
		CheckIPReputation(ctx, cfg, nil)
		if got := collector.contains("ip_reputation"); got != (failure != nil) {
			t.Errorf("journal error %v: incomplete = %v", failure, got)
		}
	}
}

func TestReputationSSHJournalRequiresRecentPosition(t *testing.T) {
	now := time.Now().Truncate(time.Microsecond)
	const ip = "203.0.113.74"
	cfg := listIPs(t, ip)
	sightingLogs(t, nil)
	for name, at := range map[string]time.Time{
		"stale":        now.Add(-reputationSightingWindow - time.Microsecond),
		"future":       now.Add(time.Microsecond),
		"unpositioned": {},
	} {
		t.Run(name, func(t *testing.T) {
			line := sshJournalLogin("ssh.service", "0", "journal", ip, at)
			if at.IsZero() {
				line.Position = maillog.Position{}
			}
			withSSHJournal(t, nil, line)
			ips, _, _ := collectRecentSightings(context.Background(), cfg, now)
			if source, ok := ips[ip]; ok {
				t.Errorf("unusable login nominated %s via %s", ip, source)
			}
		})
	}
}

func TestReputationSSHJournalKeepsLastLoginAtSameTime(t *testing.T) {
	now := time.Now().Truncate(time.Microsecond)
	const ip = "203.0.113.75"
	cfg := listIPs(t, ip)
	sightingLogs(t, nil)
	first := sshJournalLogin("sshd.service", "0", "syslog", ip, now.Add(-reputationSightingWindow))
	last := first
	last.Position.Cursor = "jc1:00000000000000000000000000000001"
	withSSHJournal(t, nil, first, last)
	_, records, _ := collectRecentSightings(context.Background(), cfg, now)
	if got := records[ip].cursor; got != last.Position.Cursor {
		t.Errorf("kept cursor %q, want latest %q", got, last.Position.Cursor)
	}
}
