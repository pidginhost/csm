//go:build linux

package firewall

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
)

func (e *Engine) blockSnapshotLocked() (blockSnapshot, error) {
	return e.readBlockSnapshotLocked(e.loadStateFileRawLocked, blockFamilies{v4: true, v6: true})
}

type batchFixture struct {
	e       *Engine
	at      time.Time
	live    map[string]time.Duration // address -> kernel timeout, 0 = permanent
	expires map[string]time.Duration // address -> time left, when not its timeout
	err     error                    // dump failure
	sends   int                      // kernel batches sent
	sent    []netlink.Message        // every message of those batches
	reply   func([]netlink.Message) ([]netlink.Message, error)
	onFlush func() // what an acknowledged batch leaves in the kernel
	// rules is the input chain the rule dump returns; onRuleDump, when set,
	// runs before the nth dump returns them.
	rules      []*nftables.Rule
	ruleDumps  int
	onRuleDump func(n int)
}

func newBatchFixture(t testing.TB, state FirewallState) *batchFixture {
	t.Helper()
	dir := t.TempDir()
	writeEngineStateFile(t, dir, state)
	f := &batchFixture{at: time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC), live: map[string]time.Duration{}, expires: map[string]time.Duration{}}
	table := &nftables.Table{Name: "csm", Family: nftables.TableFamilyINet}
	f.e = &Engine{
		statePath:        dir,
		cfg:              &FirewallConfig{IPv6: true, InfraIPs: []string{"198.51.100.0/28"}},
		setBlocked:       &nftables.Set{Table: table, Name: "blocked_ips", KeyType: nftables.TypeIPAddr, HasTimeout: true},
		setBlocked6:      &nftables.Set{Table: table, Name: "blocked_ips6", KeyType: nftables.TypeIP6Addr, HasTimeout: true},
		localAddrsLookup: func() ([]string, error) { return []string{"192.0.2.50"}, nil },
		softAllowFn:      func(ip string) bool { return ip == "203.0.113.32" },
	}
	f.e.expiryClock = func() time.Time { return f.at }
	f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
		if f.err != nil {
			return nil, f.err
		}
		var out []nftables.SetElement
		for ip, timeout := range f.live {
			parsed := net.ParseIP(ip)
			key := []byte(parsed.To4())
			if key == nil {
				key = parsed.To16()
			}
			if (len(key) == net.IPv4len) != (set == f.e.setBlocked) {
				continue
			}
			left, ok := f.expires[ip]
			if !ok {
				left = timeout
			}
			out = append(out, nftables.SetElement{Key: key, Timeout: timeout, Expires: left})
		}
		return out, nil
	}
	f.rules = inputRules(f.e.setBlocked, f.e.setBlocked6)
	f.e.blockRuleDump = func() ([]*nftables.Rule, error) {
		f.ruleDumps++
		if f.onRuleDump != nil {
			f.onRuleDump(f.ruleDumps)
		}
		return slices.Clone(f.rules), nil
	}
	conn, err := nftables.New(nftables.WithTestDial(func(req []netlink.Message) ([]netlink.Message, error) {
		if len(req) == 0 {
			return nil, io.EOF
		}
		f.sends++
		f.sent = append(f.sent, req...)
		if f.reply != nil {
			return f.reply(req)
		}
		if f.onFlush != nil {
			f.onFlush()
		}
		var acks []netlink.Message
		for _, msg := range req {
			if msg.Header.Flags&netlink.Acknowledge != 0 {
				acks = append(acks, netlink.Message{Header: netlink.Header{Length: 4, Type: netlink.Error, Sequence: msg.Header.Sequence, PID: msg.Header.PID}, Data: []byte{0, 0, 0, 0}})
			}
		}
		return acks, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	f.e.conn = conn
	return f
}

func (f *batchFixture) member(action, ip string) BlockMember {
	return BlockMember{Action: action, IP: ip, Reason: "lane general", ExpiresAt: f.at.Add(time.Hour)}
}

func TestCheckBlockBatchRefusesOnlyInvalidMembers(t *testing.T) {
	f := newBatchFixture(t, FirewallState{
		Blocked: []BlockedEntry{
			{IP: "203.0.113.40", Reason: "operator"},
			{IP: "203.0.113.42", ActionID: "act_earlier", Unverified: true, ExpiresAt: time.Date(2026, 3, 4, 6, 0, 0, 0, time.UTC)},
		},
		Allowed:     []AllowedEntry{{IP: "203.0.113.30", Reason: "operator"}},
		PortAllowed: []PortAllowEntry{{IP: "203.0.113.31", Port: 443, Proto: "tcp"}},
	})
	f.live["203.0.113.41"] = time.Hour

	m := func(action, ip string, edit func(*BlockMember)) BlockMember {
		member := f.member(action, ip)
		if edit != nil {
			edit(&member)
		}
		return member
	}
	cases := []struct {
		member BlockMember
		want   BlockRefusal
	}{
		{m("act_v4", "203.0.113.20", nil), ""},
		{m("act bad", "203.0.113.21", nil), BlockRefusedInvalid},
		{m("", "203.0.113.21", nil), BlockRefusedInvalid},
		{m(strings.Repeat("a", 65), "203.0.113.21", nil), BlockRefusedInvalid},
		{m("act_badip", "203.0.113.999", nil), BlockRefusedInvalid},
		{m("act_upper", "2001:DB8::21", nil), BlockRefusedInvalid},
		{m("act_mapped", "::ffff:203.0.113.22", nil), BlockRefusedInvalid},
		{m("act_newline", "203.0.113.23", func(b *BlockMember) { b.Reason = "a\nb" }), BlockRefusedInvalid},
		{m("act_utf8", "203.0.113.23", func(b *BlockMember) { b.Reason = "\xff" }), BlockRefusedInvalid},
		{m("act_long", "203.0.113.23", func(b *BlockMember) { b.Reason = strings.Repeat("r", MaxBlockReasonBytes+1) }), BlockRefusedInvalid},
		{m("act_permanent", "203.0.113.23", func(b *BlockMember) { b.ExpiresAt = time.Time{} }), BlockRefusedInvalid},
		{m("act_expired", "203.0.113.24", func(b *BlockMember) { b.ExpiresAt = f.at.Add(500 * time.Microsecond) }), BlockRefusedExpired},
		{m("act_infra", "198.51.100.1", nil), BlockRefusedProtected},
		{m("act_loop", "127.0.0.1", nil), BlockRefusedProtected},
		{m("act_local", "192.0.2.50", nil), BlockRefusedProtected},
		{m("act_allowed", "203.0.113.30", nil), BlockRefusedAllowed},
		{m("act_port", "203.0.113.31", nil), BlockRefusedAllowed},
		{m("act_bot", "203.0.113.32", nil), BlockRefusedAllowed},
		{m("act_again", "203.0.113.20", nil), BlockRefusedDuplicate},
		{m("act_v4", "203.0.113.25", nil), BlockRefusedDuplicate},
		{m("act_row", "203.0.113.40", nil), BlockRefusedPending},
		{m("act_kernel", "203.0.113.41", nil), BlockRefusedPending},
		{m("act_unknown", "203.0.113.42", nil), BlockRefusedPending},
		{m("act_v6", "2001:db8::20", nil), ""},
		{m("act_after", "203.0.113.21", nil), ""},
	}
	members := make([]BlockMember, len(cases))
	for i, tc := range cases {
		members[i] = tc.member
	}
	got, err := f.e.CheckBlockBatch(members)
	if err != nil {
		t.Fatal(err)
	}
	for i, tc := range cases {
		if got[i] != tc.want {
			t.Errorf("member %d (%s %s) = %q, want %q", i, tc.member.Action, tc.member.IP, got[i], tc.want)
		}
	}
}

// An address counts as already blocked only when a verified row and its
// kernel element agree: a permanent row with an untimed
// element, or a timed row whose element has the time the row has left.
// Any other occupancy waits for recovery; an expired row with no element
// holds nothing.
func TestCheckBlockBatchNeedsProofOfAnExistingEffect(t *testing.T) {
	f := newBatchFixture(t, FirewallState{Blocked: []BlockedEntry{
		{IP: "203.0.113.40", Reason: "operator"},
		{IP: "203.0.113.41", Reason: "automatic", ActionID: "act_timed", ExpiresAt: time.Date(2026, 3, 4, 6, 6, 7, 0, time.UTC)},
		{IP: "203.0.113.42", Reason: "operator"},
		{IP: "203.0.113.43", Reason: "automatic", ExpiresAt: time.Date(2026, 3, 4, 6, 6, 7, 0, time.UTC)},
		{IP: "203.0.113.44", Reason: "automatic", ExpiresAt: time.Date(2026, 3, 4, 6, 6, 7, 0, time.UTC)},
		{IP: "203.0.113.45", Reason: "automatic", ActionID: "act_unproven", Unverified: true, ExpiresAt: time.Date(2026, 3, 4, 6, 6, 7, 0, time.UTC)},
		{IP: "203.0.113.46", Reason: "automatic", ExpiresAt: time.Date(2026, 3, 4, 5, 0, 0, 0, time.UTC)},
		{IP: "203.0.113.47", Reason: "automatic", ExpiresAt: time.Date(2026, 3, 4, 5, 0, 0, 0, time.UTC)},
		{IP: "203.0.113.48", Reason: "automatic", ExpiresAt: time.Date(2026, 3, 4, 6, 6, 7, 0, time.UTC)},
	}})
	f.live["203.0.113.40"] = 0             // permanent row, untimed element
	f.live["203.0.113.41"] = time.Hour     // timed row, element with its hour left
	f.live["203.0.113.42"] = time.Hour     // permanent row, timed element
	f.live["203.0.113.43"] = 0             // timed row, untimed element
	f.live["203.0.113.44"] = 2 * time.Hour // timed row, element outlives it
	f.live["203.0.113.45"] = time.Hour     // unverified row
	f.live["203.0.113.47"] = time.Hour     // expired row, live element
	f.live["203.0.113.48"] = time.Hour     // timed row, element ends sooner
	f.expires["203.0.113.41"] = time.Hour - 500*time.Millisecond
	f.expires["203.0.113.48"] = 10 * time.Minute
	cases := []struct {
		ip   string
		want BlockRefusal
	}{
		{"203.0.113.40", BlockRefusedExisting},
		{"203.0.113.41", BlockRefusedExisting},
		{"203.0.113.42", BlockRefusedPending},
		{"203.0.113.43", BlockRefusedPending},
		{"203.0.113.44", BlockRefusedPending},
		{"203.0.113.45", BlockRefusedPending},
		{"203.0.113.46", ""},
		{"203.0.113.47", BlockRefusedPending},
		{"203.0.113.48", BlockRefusedPending},
	}
	members := make([]BlockMember, len(cases))
	for i, tc := range cases {
		members[i] = f.member(fmt.Sprintf("act_m%d", i), tc.ip)
	}
	got, err := f.e.CheckBlockBatch(members)
	if err != nil {
		t.Fatal(err)
	}
	for i, tc := range cases {
		if got[i] != tc.want {
			t.Errorf("%s = %q, want %q", tc.ip, got[i], tc.want)
		}
	}
}

// Only the exact effect counts as existing: a proven block that
// ends before the member defers it until that block has ended.
func TestCheckBlockBatchNeedsABlockThatCoversTheMember(t *testing.T) {
	f := newBatchFixture(t, FirewallState{Blocked: []BlockedEntry{
		{IP: "203.0.113.50", Reason: "automatic", ExpiresAt: time.Date(2026, 3, 4, 5, 56, 7, 0, time.UTC)},
		{IP: "203.0.113.51", Reason: "automatic", ExpiresAt: time.Date(2026, 3, 4, 6, 6, 6, 500_000_000, time.UTC)},
		{IP: "203.0.113.52", Reason: "automatic", ExpiresAt: time.Date(2026, 3, 4, 7, 6, 7, 0, time.UTC)},
		{IP: "203.0.113.53", Reason: "operator"},
		{IP: "203.0.113.54", Reason: "automatic", ExpiresAt: time.Date(2026, 3, 4, 6, 6, 6, 0, time.UTC)},
		{IP: "203.0.113.55", Reason: "automatic", ExpiresAt: time.Date(2026, 3, 4, 6, 6, 5, 999_999_999, time.UTC)},
	}})
	f.live["203.0.113.50"] = 50 * time.Minute // ten minutes short of the member
	f.live["203.0.113.51"] = time.Hour - 500*time.Millisecond
	f.live["203.0.113.52"] = 2 * time.Hour
	f.live["203.0.113.53"] = 0
	f.live["203.0.113.54"] = time.Hour - time.Second
	f.live["203.0.113.55"] = time.Hour - time.Second - time.Nanosecond
	cases := []struct {
		ip   string
		want BlockRefusal
	}{
		{"203.0.113.50", BlockRefusedPending},
		{"203.0.113.51", BlockRefusedExisting},
		{"203.0.113.52", BlockRefusedExisting},
		{"203.0.113.53", BlockRefusedExisting},
		{"203.0.113.54", BlockRefusedExisting},
		{"203.0.113.55", BlockRefusedPending},
	}
	members := make([]BlockMember, len(cases))
	for i, tc := range cases {
		members[i] = f.member(fmt.Sprintf("act_c%d", i), tc.ip)
	}
	got, err := f.e.CheckBlockBatch(members)
	if err != nil {
		t.Fatal(err)
	}
	for i, tc := range cases {
		if got[i] != tc.want {
			t.Errorf("%s = %q, want %q", tc.ip, got[i], tc.want)
		}
	}
	// The same rule holds when the batch applies.
	results, err := f.e.ApplyBlockBatch(members[:1])
	if err != nil || len(results) != 1 || results[0].Effect != BlockFailed || results[0].Refusal != BlockRefusedPending {
		t.Fatalf("apply = %+v, %v; want the short block refused as pending", results, err)
	}
}

// An existing effect names the block that holds the address, the same way
// on every check and after a restart: the admission action that wrote the
// row, or a digest of an operator or earlier row's identity.
func TestCheckBlockBatchNamesTheBlockThatHoldsAnAddress(t *testing.T) {
	act := "act_0123456789abcdef0123456789abcdef"
	expires := time.Date(2026, 3, 4, 6, 6, 7, 0, time.UTC)
	blockedAt := time.Date(2026, 3, 1, 2, 3, 4, 5, time.UTC)
	state := FirewallState{Blocked: []BlockedEntry{
		{IP: "203.0.113.60", Reason: "automatic", Source: SourceAutoResponse, ActionID: act, ExpiresAt: expires},
		{IP: "203.0.113.61", Reason: "operator", Source: SourceWebUI, BlockedAt: blockedAt},
		{IP: "203.0.113.62", Reason: "automatic", ActionID: "act_fedcba9876543210fedcba9876543210", Unverified: true, ExpiresAt: expires},
	}}
	sum := sha256.Sum256([]byte("203.0.113.61\x00" + SourceWebUI + "\x00" + blockedAt.Format(time.RFC3339Nano) + "\x00" + time.Time{}.Format(time.RFC3339Nano)))
	want := []BlockCheck{
		{Refusal: BlockRefusedExisting, Existing: ExistingBlock{ID: act, ExpiresAt: expires}},
		{Refusal: BlockRefusedExisting, Existing: ExistingBlock{ID: "eff_" + hex.EncodeToString(sum[:16])}},
		{Refusal: BlockRefusedPending},
	}
	for restart := 0; restart < 2; restart++ {
		f := newBatchFixture(t, state)
		f.live["203.0.113.60"] = time.Hour
		f.live["203.0.113.61"] = 0
		f.live["203.0.113.62"] = time.Hour
		members := []BlockMember{f.member("act_n0", "203.0.113.60"), f.member("act_n1", "203.0.113.61"), f.member("act_n2", "203.0.113.62")}
		for i := 0; i < 2; i++ {
			got, err := f.e.CheckBlockBatchEffects(members)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("restart %d, check %d = %+v, %v; want %+v", restart, i, got, err, want)
			}
		}
		results, err := f.e.ApplyBlockBatch(members[:2])
		if err != nil || len(results) != 2 || results[0].Existing != want[0].Existing || results[1].Existing != want[1].Existing {
			t.Fatalf("apply = %+v, %v; want each existing effect named", results, err)
		}
	}
}

func TestCheckBlockBatchRefusesIPv6WithoutItsSet(t *testing.T) {
	f := newBatchFixture(t, FirewallState{})
	f.e.cfg.IPv6 = false
	f.e.setBlocked6 = nil
	got, err := f.e.CheckBlockBatch([]BlockMember{f.member("act_v6", "2001:db8::20"), f.member("act_v4", "203.0.113.20")})
	if err != nil || got[0] != BlockRefusedUnsupported || got[1] != "" {
		t.Fatalf("CheckBlockBatch = %q, %v; want unsupported then accepted", got, err)
	}
}

func TestCheckBlockBatchSkipsDisabledIPv6WithAStaleSet(t *testing.T) {
	f := newBatchFixture(t, FirewallState{})
	f.e.cfg.IPv6 = false
	f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
		if set == f.e.setBlocked6 {
			t.Fatal("disabled IPv6 reached a stale set")
		}
		return nil, nil
	}
	got, err := f.e.CheckBlockBatch([]BlockMember{f.member("act_v6", "2001:db8::20"), f.member("act_v4", "203.0.113.20")})
	if err != nil || len(got) != 2 || got[0] != BlockRefusedUnsupported || got[1] != "" {
		t.Fatalf("answers %q, %v; disabled IPv6 must refuse alone", got, err)
	}
}

// Capacity is the ledger's before reservation and the apply's after it:
// a check before anything is reserved never answers set_full, so a member
// that may evict is not deferred before its victim is known. The apply
// fills the temporary set in order.
func TestCheckBlockBatchLeavesCapacityToTheApply(t *testing.T) {
	f := newBatchFixture(t, FirewallState{})
	f.e.cfg.DenyTempIPLimit = 3
	f.live["203.0.113.50"] = time.Hour
	f.live["203.0.113.51"] = 0 // permanent: takes no temporary slot
	members := []BlockMember{
		f.member("act_one", "203.0.113.20"),
		f.member("act bad", "203.0.113.21"),
		f.member("act_two", "2001:db8::20"),
		f.member("act_three", "203.0.113.22"),
		f.member("act_four", "203.0.113.23"),
	}
	got, err := f.e.CheckBlockBatch(members)
	want := []BlockRefusal{"", BlockRefusedInvalid, "", "", ""}
	if err != nil || fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("CheckBlockBatch = %q, %v; want %q", got, err, want)
	}
	f.kernelHolds(map[string]time.Duration{"203.0.113.20": time.Hour, "2001:db8::20": time.Hour})
	results, err := f.e.ApplyBlockBatch(members)
	if got := effects(results); err != nil || got != "applied/ failed/invalid applied/ failed/set_full failed/set_full" {
		t.Fatalf("ApplyBlockBatch = %s, %v", got, err)
	}
}

func TestCheckBlockBatchRefusesTheWholeCall(t *testing.T) {
	f := newBatchFixture(t, FirewallState{})
	tooMany := make([]BlockMember, MaxBlockBatchMembers+1)
	for i := range tooMany {
		tooMany[i] = f.member(fmt.Sprintf("act_%d", i), fmt.Sprintf("203.0.113.%d", i+1))
	}
	if _, err := f.e.CheckBlockBatch(tooMany); err == nil {
		t.Fatal("a batch over the member bound was checked")
	}
	if got, err := f.e.CheckBlockBatch(tooMany[:MaxBlockBatchMembers]); err != nil || len(got) != MaxBlockBatchMembers {
		t.Fatalf("a full batch = %d results, %v", len(got), err)
	}
	if _, err := f.e.CheckBlockBatch(nil); err == nil {
		t.Fatal("an empty batch was checked")
	}

	f.err = errors.New("dump failed")
	if _, err := f.e.CheckBlockBatch(tooMany[:1]); err == nil {
		t.Fatal("a batch was checked without a kernel snapshot")
	}
	f.err = nil

	f.e.setBlocked = nil
	if _, err := f.e.CheckBlockBatch(tooMany[:1]); err == nil {
		t.Fatal("a batch was checked before the ruleset exists")
	}
}

func TestCheckBlockBatchUsesOneAllowSnapshot(t *testing.T) {
	for _, replace := range []bool{false, true} {
		t.Run(fmt.Sprint(replace), func(t *testing.T) {
			at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
			f := newBatchFixture(t, FirewallState{Allowed: []AllowedEntry{
				{IP: "203.0.113.20", ExpiresAt: at.Add(time.Second)},
				{IP: "2001:db8::20", ExpiresAt: at.Add(time.Second)},
			}})
			reads := 0
			f.e.expiryClock = func() time.Time { reads++; return at.Add(time.Duration(reads-1) * time.Hour) }
			f.e.liveBlockedDump = func(*nftables.Set) ([]nftables.SetElement, error) {
				if replace {
					writeEngineStateFile(t, f.e.statePath, FirewallState{})
				}
				return nil, nil
			}
			// Each clock read is an hour later: allows pruned at any read but
			// the first would be gone. Proof aging reads the clock again.
			v4, v6 := f.member("act_v4", "203.0.113.20"), f.member("act_v6", "2001:db8::20")
			v4.ExpiresAt, v6.ExpiresAt = at.Add(24*time.Hour), at.Add(24*time.Hour)
			got, err := f.e.CheckBlockBatch([]BlockMember{v4, v6})
			if err != nil || reads == 0 || len(got) != 2 || got[0] != BlockRefusedAllowed || got[1] != BlockRefusedAllowed {
				t.Fatalf("answers %q, error %v, clock reads %d; want one allow snapshot", got, err, reads)
			}
		})
	}
}

func TestCheckBlockBatchRejectsUnrepresentableExpiryAlone(t *testing.T) {
	f := newBatchFixture(t, FirewallState{})
	bad := f.member("act_v4", "203.0.113.20")
	bad.ExpiresAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	got, err := f.e.CheckBlockBatch([]BlockMember{bad, f.member("act_v4", "203.0.113.20")})
	if err != nil || len(got) != 2 || got[0] != BlockRefusedInvalid || got[1] != "" {
		t.Fatalf("answers %q, %v; invalid expiry must not poison a valid member", got, err)
	}
}

func TestCheckBlockBatchValidatesTheExpiryInstantYear(t *testing.T) {
	f := newBatchFixture(t, FirewallState{})
	f.at = time.Date(9999, 12, 31, 23, 0, 0, 0, time.UTC)
	f.e.expiryClock = func() time.Time { return f.at }
	bad := f.member("act_v4", "203.0.113.20")
	bad.ExpiresAt = bad.ExpiresAt.In(time.FixedZone("example", -60*60))
	good := f.member("act_v4", "203.0.113.20")
	good.ExpiresAt = f.at.Add(30 * time.Minute)
	got, err := f.e.CheckBlockBatch([]BlockMember{bad, good})
	if err != nil || len(got) != 2 || got[0] != BlockRefusedInvalid || got[1] != "" {
		t.Fatalf("answers %q, %v; expiry instant outside JSON years must refuse alone", got, err)
	}
}

func TestCheckBlockBatchIgnoresWrongFamilyKeys(t *testing.T) {
	f := newBatchFixture(t, FirewallState{})
	f.e.cfg.DenyTempIPLimit = 1
	f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
		if set == f.e.setBlocked6 {
			return []nftables.SetElement{{Key: net.ParseIP("203.0.113.20").To16(), Timeout: time.Hour}}, nil
		}
		return nil, nil
	}
	got, err := f.e.CheckBlockBatch([]BlockMember{f.member("act_v4", "203.0.113.20")})
	if err != nil || len(got) != 1 || got[0] != "" {
		t.Fatalf("answers %q, %v; wrong-family key must not name a target", got, err)
	}
	f.e.mu.Lock()
	snap, err := f.e.blockSnapshotLocked()
	f.e.mu.Unlock()
	if err != nil || snap.temp != 0 {
		t.Fatalf("temporary occupancy %d, %v; a wrong-family key takes no slot", snap.temp, err)
	}
}

func TestCheckBlockBatchVerifiedCallbackRunsOutsideLock(t *testing.T) {
	f := newBatchFixture(t, FirewallState{})
	f.e.softAllowFn = func(string) bool {
		if !f.e.mu.TryLock() {
			t.Fatal("verified callback runs under engine lock")
		}
		f.e.mu.Unlock()
		return false
	}
	if got, err := f.e.CheckBlockBatch([]BlockMember{f.member("act_v4", "203.0.113.20")}); err != nil || got[0] != "" {
		t.Fatalf("answers %q, %v", got, err)
	}
}

func TestCheckBlockBatchRefusesStateIntegrityHoldBeforeDump(t *testing.T) {
	f := newBatchFixture(t, FirewallState{})
	cause := errors.New("state persistence failed")
	f.e.blockBatchStateErr = errors.Join(ErrBlockBatchState, cause)
	f.e.liveBlockedDump = func(*nftables.Set) ([]nftables.SetElement, error) {
		t.Fatal("state integrity hold reached kernel snapshot")
		return nil, nil
	}
	got, err := f.e.CheckBlockBatch([]BlockMember{f.member("act_v4", "203.0.113.20")})
	if got != nil || !errors.Is(err, ErrBlockBatchState) || !errors.Is(err, cause) {
		t.Fatalf("answers %q, %v; state-integrity hold must refuse before dump", got, err)
	}
}

func TestCheckBlockBatchAgesExistingProofThroughAllSetReads(t *testing.T) {
	for _, mode := range []string{"slow_dump", "elapsed_during_v6", "expires_during_v6", "element_expires_first", "different_deadline", "wall_back", "wall_forward"} {
		t.Run(mode, func(t *testing.T) {
			at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
			left := time.Hour
			switch mode {
			case "expires_during_v6":
				left = 500 * time.Millisecond
			case "element_expires_first":
				left = 2 * time.Second
			}
			f := newBatchFixture(t, FirewallState{Blocked: []BlockedEntry{{IP: "203.0.113.40", Reason: "operator", ExpiresAt: at.Add(left)}}})
			clock := &leaseSteps{wall: at, elapsed: at}
			f.e.leaseClock = clock.read
			f.e.expiryClock = func() time.Time { return clock.wall }
			leaseNow(f.e)
			f.live["203.0.113.40"] = left
			switch mode {
			case "element_expires_first":
				f.expires["203.0.113.40"] = time.Second
			case "different_deadline":
				f.expires["203.0.113.40"] = left - 2*time.Second
			}
			original := f.e.liveBlockedDump
			f.e.liveBlockedDump = func(set *nftables.Set) ([]nftables.SetElement, error) {
				if set == f.e.setBlocked && mode == "slow_dump" {
					clock.advance(2 * time.Second)
					f.expires["203.0.113.40"] = left - 2*time.Second
				}
				if set == f.e.setBlocked6 {
					switch mode {
					case "elapsed_during_v6", "different_deadline":
						clock.advance(2 * time.Second)
					case "expires_during_v6":
						clock.advance(time.Second)
					case "element_expires_first":
						clock.advance(1500 * time.Millisecond)
					case "wall_back":
						clock.step(-time.Hour)
					case "wall_forward":
						clock.step(30 * time.Minute)
					}
				}
				return original(set)
			}
			want := BlockRefusedExisting
			if mode == "expires_during_v6" || mode == "element_expires_first" || mode == "different_deadline" || mode == "wall_forward" {
				want = BlockRefusedPending
			}
			for i := 0; i < 2; i++ {
				got, err := f.e.CheckBlockBatch([]BlockMember{f.member("act_pick", "203.0.113.40")})
				if err != nil || len(got) != 1 || got[0] != want {
					t.Fatalf("check %d: %v, %v; want %s", i, got, err, want)
				}
				// Repeat from the same host instant: a slow dump must not
				// defer a real block on every scheduling turn.
				if mode != "slow_dump" {
					break
				}
				left -= 2 * time.Second
			}
		})
	}
}

func TestCheckBlockBatchAgesExistingProofThroughMemberChecks(t *testing.T) {
	for _, ip := range []string{"203.0.113.40", "2001:db8::40"} {
		for _, delayedLookup := range []int{1, 2} {
			for _, delay := range []time.Duration{time.Second, 3 * time.Second} {
				t.Run(fmt.Sprintf("%s/lookup%d/%s", ip, delayedLookup, delay), func(t *testing.T) {
					at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
					f := newBatchFixture(t, FirewallState{Blocked: []BlockedEntry{{IP: ip, ExpiresAt: at.Add(2 * time.Second)}}})
					clock := &leaseSteps{wall: at, elapsed: at}
					f.e.leaseClock, f.e.expiryClock = clock.read, func() time.Time { return clock.wall }
					f.live[ip] = 2 * time.Second
					lookups := 0
					f.e.localAddrsLookup = func() ([]string, error) {
						lookups++
						if lookups == delayedLookup {
							clock.advance(delay)
							clock.step(-time.Hour)
						}
						// A failed refresh is retried by the next member.
						return nil, errors.New("fixture interface lookup failure")
					}
					writes := f.countWrites(t)
					// The held member ends with the row, so the row covers it.
					held := f.member("act_held", ip)
					held.ExpiresAt = at.Add(2 * time.Second)
					got, err := f.e.CheckBlockBatch([]BlockMember{held, f.member("act_new", "203.0.113.20")})
					want := BlockRefusedExisting
					if delay > 2*time.Second {
						want = BlockRefusedPending
					}
					if err != nil || len(got) != 2 || got[0] != want || got[1] != "" {
						t.Fatalf("refusals %v, %v; want [%s, accepted]", got, err, want)
					}
					if lookups != 2 || *writes != 0 || f.sends != 0 {
						t.Fatalf("check made %d lookups, %d writes and %d sends", lookups, *writes, f.sends)
					}
				})
			}
		}
	}
}

// Deferral ends when the short row and its element expire. The first
// apply changes neither state nor the kernel; the later apply runs once.
func TestCheckBlockBatchShortBlockEventuallyReleasesMember(t *testing.T) {
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	f := newBatchFixture(t, FirewallState{Blocked: []BlockedEntry{{
		IP: "203.0.113.50", Reason: "automatic", ExpiresAt: at.Add(time.Minute),
	}}})
	f.live["203.0.113.50"] = time.Minute
	m := f.member("act_waiting", "203.0.113.50")
	writes := f.countWrites(t)
	results, err := f.e.ApplyBlockBatch([]BlockMember{m})
	if err != nil || len(results) != 1 || results[0].Refusal != BlockRefusedPending || f.sends != 0 || *writes != 0 {
		t.Fatalf("short hold applied: %+v, %v, sends=%d writes=%d", results, err, f.sends, *writes)
	}
	f.at = at.Add(time.Minute + time.Second)
	delete(f.live, m.IP)
	refusals, err := f.e.CheckBlockBatch([]BlockMember{m})
	if err != nil || len(refusals) != 1 || refusals[0] != "" {
		t.Fatalf("expired hold still defers: %v, %v", refusals, err)
	}
	f.onFlush = func() { f.live[m.IP] = m.ExpiresAt.Sub(f.at) }
	results, err = f.e.ApplyBlockBatch([]BlockMember{m})
	if err != nil || len(results) != 1 || results[0].Effect != BlockApplied || f.sends != 1 {
		t.Fatalf("released member = %+v, %v, sends=%d", results, err, f.sends)
	}
}

// A request can name an earlier end than its own expiry as enough. Only a
// proven block answers it, and one that ends well before it stays shorter.
func TestCheckBlockBatchJudgesTheNeededEnd(t *testing.T) {
	needed := time.Date(2026, 3, 4, 5, 46, 7, 0, time.UTC) // twenty minutes before the member's own expiry
	f := newBatchFixture(t, FirewallState{Blocked: []BlockedEntry{
		{IP: "203.0.113.50", Reason: "automatic", ExpiresAt: needed},
		{IP: "203.0.113.51", Reason: "automatic", ExpiresAt: needed.Add(-blockRepeatSlack)},
		{IP: "203.0.113.52", Reason: "automatic", ExpiresAt: needed.Add(-blockRepeatSlack - time.Nanosecond)},
		{IP: "203.0.113.53", Reason: "automatic", ActionID: "act_earlier", Unverified: true, ExpiresAt: needed},
		{IP: "203.0.113.54", Reason: "automatic", ExpiresAt: needed},
	}})
	for ip, end := range map[string]time.Time{
		"203.0.113.50": needed, "203.0.113.51": needed.Add(-blockRepeatSlack),
		"203.0.113.52": needed.Add(-blockRepeatSlack - time.Nanosecond), "203.0.113.53": needed,
	} {
		f.live[ip] = end.Sub(f.at)
	}
	want := []BlockRefusal{BlockRefusedExisting, BlockRefusedExisting, BlockRefusedPending, BlockRefusedPending, BlockRefusedPending}
	members := make([]BlockMember, len(want))
	for i := range want {
		members[i] = f.member(fmt.Sprintf("act_n%d", i), fmt.Sprintf("203.0.113.%d", 50+i))
		members[i].Needed = needed
	}
	got, err := f.e.CheckBlockBatch(members)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("answers = %q, %v; want %q", got, err, want)
	}
	// The same rule holds when the batch applies.
	results, err := f.e.ApplyBlockBatch(members[1:2])
	if err != nil || len(results) != 1 || results[0].Refusal != BlockRefusedExisting {
		t.Fatalf("apply = %+v, %v; want the existing block to answer", results, err)
	}
}
