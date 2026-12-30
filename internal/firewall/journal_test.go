package firewall

import (
	"testing"
	"time"
)

func TestJournalVerdict(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	row := func(ip string, until time.Time) BlockedEntry {
		return BlockedEntry{IP: ip, Reason: "test", Source: SourceCLI, BlockedAt: at, ExpiresAt: until}
	}
	blocks := func(rows ...BlockedEntry) FirewallState { return FirewallState{Blocked: rows} }
	const ip, other = "192.0.2.1", "192.0.2.9"
	forever, timed := row(ip, time.Time{}), row(ip, at.Add(time.Hour))
	block := ActionRequest{ID: "a", Operation: "block", Target: ip}
	port := PortAllowEntry{IP: "2001:db8::1", Port: 443, Proto: "tcp", Source: SourceCLI}
	subnet := SubnetEntry{CIDR: "198.51.100.0/24", BlockedAt: at}

	for _, tc := range []struct {
		name                 string
		req                  ActionRequest
		evicted              string
		before, after, saved FirewallState
		now                  time.Time
		want                 string
	}{
		{name: "nothing saved", req: block, before: blocks(), after: blocks(forever), saved: blocks(), want: JournalFailed},
		{name: "saved", req: block, before: blocks(), after: blocks(forever), saved: blocks(forever), want: JournalApplied},
		{name: "saved beside other rows", req: block, before: blocks(), after: blocks(forever), saved: blocks(row(other, time.Time{}), forever), want: JournalApplied},
		{name: "changed since", req: block, before: blocks(), after: blocks(forever), saved: blocks(timed), want: JournalSuperseded},
		{name: "nothing to change", req: ActionRequest{ID: "a", Operation: "unblock", Target: ip}, before: blocks(), after: blocks(), saved: blocks(), want: JournalApplied},
		{name: "other spelling", req: ActionRequest{ID: "a", Operation: "block", Target: "::ffff:192.0.2.1"}, before: blocks(), after: blocks(forever), saved: blocks(row("::ffff:192.0.2.1", time.Time{})), want: JournalApplied},
		{name: "expired row still saved", req: block, before: blocks(), after: blocks(timed), saved: blocks(timed), now: at.Add(2 * time.Hour), want: JournalApplied},
		{name: "expired row cleaned up", req: block, before: blocks(), after: blocks(timed), saved: blocks(), now: at.Add(2 * time.Hour), want: JournalSuperseded},
		{name: "expired row replaced a live one", req: block, before: blocks(forever), after: blocks(timed), saved: blocks(), now: at.Add(2 * time.Hour), want: JournalApplied},
		{name: "evicted row gone", req: block, evicted: other, before: blocks(row(other, time.Time{})), after: blocks(forever), saved: blocks(forever), want: JournalApplied},
		{name: "evicted row back", req: block, evicted: other, before: blocks(row(other, time.Time{})), after: blocks(forever), saved: blocks(forever, row(other, time.Time{})), want: JournalSuperseded},
		{name: "port rule", req: ActionRequest{ID: "a", Operation: "configure_port_allow", Target: "2001:db8:0::1:443/tcp"}, after: FirewallState{PortAllowed: []PortAllowEntry{port}}, saved: FirewallState{PortAllowed: []PortAllowEntry{port}}, want: JournalApplied},
		{name: "range", req: ActionRequest{ID: "a", Operation: "unblock_subnet", Target: subnet.CIDR}, before: FirewallState{BlockedNet: []SubnetEntry{subnet}}, saved: FirewallState{BlockedNet: []SubnetEntry{subnet}}, want: JournalFailed},
		{name: "allow lifts the block", req: ActionRequest{ID: "a", Operation: "allow", Target: ip}, before: blocks(forever), after: FirewallState{Allowed: []AllowedEntry{{IP: ip}}}, saved: FirewallState{Blocked: []BlockedEntry{forever}, Allowed: []AllowedEntry{{IP: ip}}}, want: JournalSuperseded},
		{name: "flush saved", req: ActionRequest{ID: "a", Operation: "flush", Target: "*"}, before: blocks(forever), saved: blocks(), want: JournalApplied},
		{name: "flush not saved", req: ActionRequest{ID: "a", Operation: "flush", Target: "*"}, before: blocks(forever), saved: blocks(forever), want: JournalFailed},
		{name: "blocked again after a flush", req: ActionRequest{ID: "a", Operation: "flush", Target: "*"}, before: blocks(forever), saved: blocks(row(other, time.Time{})), want: JournalSuperseded},
		{name: "apply", req: ActionRequest{ID: "a", Operation: "apply", Target: "csm"}, before: blocks(forever), after: blocks(forever), saved: blocks(forever), want: JournalSuperseded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := tc.now
			if now.IsZero() {
				now = at.Add(time.Minute)
			}
			rec := newJournalRecord(tc.req, tc.evicted, tc.before, tc.after, at)
			if got, detail := rec.verdict(tc.saved, now, now); got != tc.want || detail == "" {
				t.Fatalf("verdict = %q (%q), want %q", got, detail, tc.want)
			}
		})
	}
}

// A record keeps only the rows it touches, whatever the size of the state.
func TestJournalRecordKeepsOnlyItsRows(t *testing.T) {
	state := FirewallState{Allowed: []AllowedEntry{{IP: "192.0.2.1"}}}
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		state.Blocked = append(state.Blocked, BlockedEntry{IP: ip})
	}
	rec := newJournalRecord(ActionRequest{ID: "a", Operation: "block", Target: "192.0.2.1"}, "192.0.2.3", state, state, time.Now())
	if len(rec.Before.Blocked) != 2 || len(rec.Before.Allowed) != 0 || rec.Summary != nil {
		t.Fatalf("record holds %+v", rec.Before)
	}
	flush := newJournalRecord(ActionRequest{ID: "b", Operation: "flush", Target: "*"}, "", state, FirewallState{}, time.Now())
	if len(flush.Before.Blocked) != 0 || flush.Summary == nil || flush.Summary.Count != 3 || flush.Summary.Digest == "" {
		t.Fatalf("flush record = %+v", flush)
	}
}
