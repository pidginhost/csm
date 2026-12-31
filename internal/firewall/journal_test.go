package firewall

import (
	"encoding/json"
	"strings"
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
		{name: "empty address is not an eviction", req: block, after: blocks(forever), saved: blocks(BlockedEntry{}, forever), want: JournalApplied},
		{name: "changed since", req: block, before: blocks(), after: blocks(forever), saved: blocks(timed), want: JournalSuperseded},
		{name: "nothing to change", req: ActionRequest{ID: "a", Operation: "unblock", Target: ip}, before: blocks(), after: blocks(), saved: blocks(), want: JournalApplied},
		{name: "other spelling", req: ActionRequest{ID: "a", Operation: "block", Target: "::ffff:192.0.2.1"}, before: blocks(), after: blocks(forever), saved: blocks(row("::ffff:192.0.2.1", time.Time{})), want: JournalApplied},
		{name: "expired row still saved", req: block, before: blocks(), after: blocks(timed), saved: blocks(timed), now: at.Add(2 * time.Hour), want: JournalApplied},
		{name: "expired row cleaned up", req: block, before: blocks(), after: blocks(timed), saved: blocks(), now: at.Add(2 * time.Hour), want: JournalSuperseded},
		{name: "expired row replaced a live one", req: block, before: blocks(forever), after: blocks(timed), saved: blocks(), now: at.Add(2 * time.Hour), want: JournalApplied},
		{name: "evicted row gone", req: block, evicted: other, before: blocks(row(other, time.Time{})), after: blocks(forever), saved: blocks(forever), want: JournalApplied},
		{name: "evicted row back", req: block, evicted: other, before: blocks(row(other, time.Time{})), after: blocks(forever), saved: blocks(forever, row(other, time.Time{})), want: JournalSuperseded},
		{name: "port rule", req: ActionRequest{ID: "a", Operation: "configure_port_allow", Target: "2001:db8:0::1:443/tcp"}, after: FirewallState{PortAllowed: []PortAllowEntry{port}}, saved: FirewallState{PortAllowed: []PortAllowEntry{port}}, want: JournalApplied},
		{name: "bracketed IPv6 port removal", req: ActionRequest{ID: "a", Operation: "remove_port_allow", Target: "[2001:0db8::1]:443/tcp"}, before: FirewallState{PortAllowed: []PortAllowEntry{port}}, saved: FirewallState{PortAllowed: []PortAllowEntry{port}}, want: JournalFailed},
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

func TestJournalVerdictAfterExpiry(t *testing.T) {
	const ip, other = "192.0.2.1", "192.0.2.2"
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	wall, lease := at.Add(time.Minute), at.Add(time.Hour)
	timed := BlockedEntry{IP: ip, BlockedAt: at, ExpiresAt: lease}
	live := BlockedEntry{IP: ip, BlockedAt: at}
	changed := timed
	changed.Reason = "later"
	victim := BlockedEntry{IP: other, BlockedAt: at, ExpiresAt: lease}
	allow := AllowedEntry{IP: ip, Source: SourceCLI, ExpiresAt: lease}
	earlier := AllowedEntry{IP: ip, Source: SourceWebUI, ExpiresAt: wall}
	blocks := func(rows ...BlockedEntry) FirewallState { return FirewallState{Blocked: rows} }
	allows := func(rows ...AllowedEntry) FirewallState { return FirewallState{Allowed: rows} }
	for _, tc := range []struct {
		name, operation      string
		before, after, saved FirewallState
		evicted              string
		want                 string
		expiredNote          bool
	}{
		{name: "unblock or expiry", operation: "unblock", before: blocks(timed), want: JournalSuperseded},
		{name: "unblock interrupted before expiry", operation: "unblock", before: blocks(timed), saved: blocks(timed), want: JournalFailed},
		{name: "block on lease deadline", operation: "block", after: blocks(timed), want: JournalSuperseded},
		{name: "saved at lease deadline", operation: "block", after: blocks(timed), saved: blocks(timed), want: JournalApplied, expiredNote: true},
		{name: "later expired row is still evidence", operation: "block", after: blocks(live), saved: blocks(changed), want: JournalSuperseded},
		{name: "replacement never written", operation: "block", before: blocks(timed), after: blocks(changed), saved: blocks(timed), want: JournalFailed},
		{name: "eviction or expiry", operation: "block", before: blocks(live, victim), after: blocks(live), saved: blocks(live), evicted: other, want: JournalSuperseded},
		{name: "evicted row still saved", operation: "block", before: blocks(victim), after: blocks(live), saved: blocks(live, victim), evicted: other, want: JournalSuperseded},
		{name: "live allow on wall clock", operation: "remove_allow", before: allows(allow), want: JournalApplied},
		{name: "missing live allow", operation: "temp_allow", after: allows(allow), want: JournalFailed},
		{name: "remove one allow or expiry", operation: "remove_allow", before: allows(allow, earlier), after: allows(allow), saved: allows(allow), want: JournalSuperseded},
		{name: "cleanup left one copy", operation: "remove_allow", before: allows(earlier, earlier), after: allows(earlier), saved: allows(earlier), want: JournalSuperseded},
		{name: "nothing changed before cleanup", operation: "remove_allow", before: allows(earlier), after: allows(earlier), want: JournalApplied},
		{name: "new allow saved after partial cleanup", operation: "temp_allow", before: allows(earlier), after: allows(earlier, allow), saved: allows(allow), want: JournalApplied},
		{name: "flush or expiry", operation: "flush", before: blocks(timed, victim), want: JournalSuperseded},
		{name: "flush removed live block", operation: "flush", before: blocks(live, victim), want: JournalApplied},
		{name: "empty flush", operation: "flush", want: JournalApplied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := newJournalRecord(ActionRequest{ID: "a", Operation: tc.operation, Target: ip}, tc.evicted, tc.before, tc.after, at)
			got, detail := rec.verdict(tc.saved, lease, wall)
			if got != tc.want || detail == "" || tc.expiredNote && !strings.Contains(detail, "expir") {
				t.Fatalf("verdict = %q (%q), want %q, expiry note %v", got, detail, tc.want, tc.expiredNote)
			}
		})
	}
}

func TestJournalFlushComparesWholeRows(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	first := BlockedEntry{IP: "192.0.2.1", BlockedAt: at, ExpiresAt: at.Add(time.Hour)}
	second := BlockedEntry{IP: "192.0.2.2", BlockedAt: at}
	rec := newJournalRecord(ActionRequest{ID: "a", Operation: "flush", Target: "*"}, "",
		FirewallState{Blocked: []BlockedEntry{first, second}}, FirewallState{}, at)
	first.IP = "::ffff:192.0.2.1"
	first.BlockedAt = at.In(time.FixedZone("one", 3600))
	for _, tc := range []struct {
		name   string
		change func(*BlockedEntry)
		want   string
	}{
		{"same rows", func(*BlockedEntry) {}, JournalFailed},
		{"reason", func(r *BlockedEntry) { r.Reason = "new" }, JournalSuperseded},
		{"source", func(r *BlockedEntry) { r.Source = SourceCLI }, JournalSuperseded},
		{"owner", func(r *BlockedEntry) { r.ActionID = "later" }, JournalSuperseded},
		{"unverified", func(r *BlockedEntry) { r.Unverified = true }, JournalSuperseded},
		{"automatic", func(r *BlockedEntry) { r.Automatic = true }, JournalSuperseded},
		{"spray", func(r *BlockedEntry) { r.LoginSpray = true }, JournalSuperseded},
		{"held", func(r *BlockedEntry) { r.Held = HeldStamp{At: at, Until: r.ExpiresAt} }, JournalSuperseded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := first
			tc.change(&row)
			if got, detail := rec.verdict(FirewallState{Blocked: []BlockedEntry{second, row}}, at, at); got != tc.want {
				t.Fatalf("verdict = %q (%q), want %q", got, detail, tc.want)
			}
		})
	}
}

func TestJournalFlushExpiryAfterRestart(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 6, time.FixedZone("one", 3600))
	early := BlockedEntry{IP: "192.0.2.1", ExpiresAt: at.Add(time.Hour)}
	late := BlockedEntry{IP: "192.0.2.2", ExpiresAt: at.Add(2 * time.Hour)}
	permanent := BlockedEntry{IP: "192.0.2.3"}
	for _, tc := range []struct {
		rows []BlockedEntry
		want string
	}{
		{[]BlockedEntry{early, late}, JournalSuperseded},
		{[]BlockedEntry{late, early}, JournalSuperseded},
		{[]BlockedEntry{early, permanent, late}, JournalApplied},
		{[]BlockedEntry{permanent, early, late}, JournalApplied},
	} {
		before := FirewallState{Blocked: tc.rows}
		intent := newJournalRecord(ActionRequest{ID: "a", Operation: "flush", Target: "*"}, "", before, FirewallState{}, at)
		raw, err := json.Marshal(intent)
		if err != nil {
			t.Fatal(err)
		}
		var rec JournalRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatal(err)
		}
		if got, _ := rec.verdict(before, late.ExpiresAt, at); got != JournalFailed {
			t.Errorf("unchanged list after restart: %s", got)
		}
		if got, _ := rec.verdict(FirewallState{}, early.ExpiresAt, late.ExpiresAt); got != JournalApplied {
			t.Errorf("empty list while one block was live: %s", got)
		}
		if got, _ := rec.verdict(FirewallState{}, late.ExpiresAt, at); got != tc.want {
			t.Errorf("empty list at last deadline: %s, want %s", got, tc.want)
		}
	}
}

func TestJournalSubnetSpelling(t *testing.T) {
	at := time.Now()
	for _, pair := range [][2]string{{"2001:0db8:0:1::/64", "2001:db8:0:1::/64"}, {"::ffff:192.0.2.0/120", "192.0.2.0/24"}} {
		req := ActionRequest{ID: "a", Operation: "block_subnet", Target: pair[0]}
		state := FirewallState{BlockedNet: []SubnetEntry{{CIDR: pair[1], BlockedAt: at}}}
		rec := newJournalRecord(req, "", FirewallState{}, state, at)
		if len(rec.After.BlockedNet) != 1 || rec.After.BlockedNet[0].CIDR != pair[1] {
			t.Fatalf("after for %s = %+v", pair[0], rec.After)
		}
		if got, _ := rec.verdict(FirewallState{}, at, at); got != JournalFailed {
			t.Fatalf("missing range %s: %s", pair[0], got)
		}
		state.BlockedNet[0].CIDR = pair[0]
		if got, _ := rec.verdict(state, at, at); got != JournalApplied {
			t.Fatalf("same range %s: %s", pair[0], got)
		}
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
