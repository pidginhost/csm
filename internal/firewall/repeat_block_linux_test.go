//go:build linux

package firewall

import (
	"net/netip"
	"testing"
	"time"
)

// The request may tolerate a row ending 30 seconds early. The kernel
// element must still agree with that row to within one second.
func TestRepeatBlockRequiresIndependentKernelProof(t *testing.T) {
	const ip = "203.0.113.50"
	end := time.Date(2026, 3, 4, 5, 46, 7, 0, time.UTC)
	f := newBatchFixture(t, FirewallState{Blocked: []BlockedEntry{{IP: ip, ExpiresAt: end}}})
	f.live[ip] = time.Hour
	m := f.member("act_repeat", ip)
	for _, tc := range []struct {
		request, kernel time.Duration
		want            BlockRefusal
	}{
		{30 * time.Second, time.Second, BlockRefusedExisting},
		{30*time.Second + time.Nanosecond, 0, BlockRefusedPending},
		{30 * time.Second, time.Second + time.Nanosecond, BlockRefusedPending},
		{30 * time.Second, -time.Second - time.Nanosecond, BlockRefusedPending},
	} {
		m.Needed = end.Add(tc.request)
		f.expires[ip] = end.Sub(f.at) + tc.kernel
		got, err := f.e.CheckBlockBatch([]BlockMember{m})
		if err != nil || len(got) != 1 || got[0] != tc.want {
			t.Errorf("request %v, kernel %v: got %v, %v, want %s", tc.request, tc.kernel, got, err, tc.want)
		}
	}
}

func TestRepeatAddressNeedsTheWholeLeaseFromARange(t *testing.T) {
	end := time.Date(2026, 3, 4, 6, 6, 7, 0, time.UTC)
	p := netip.MustParsePrefix("198.51.100.0/24")
	f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{{CIDR: p.String(), ExpiresAt: end}}})
	f.nets = []netip.Prefix{p}
	m := f.member("act_repeat", "198.51.100.20")
	m.Needed = end.Add(-time.Minute)
	m.ExpiresAt = end.Add(time.Nanosecond)
	if got, err := f.e.CheckBlockBatchEffects([]BlockMember{m}); err != nil || len(got) != 1 || got[0] != (BlockCheck{}) {
		t.Fatalf("shorter range answered the address: %+v, %v", got, err)
	}
	m.ExpiresAt = end
	if got, err := f.e.CheckBlockBatchEffects([]BlockMember{m}); err != nil || len(got) != 1 || got[0].Refusal != BlockRefusedExisting || !got[0].Existing.ExpiresAt.Equal(end) {
		t.Fatalf("range ending with the address: %+v, %v", got, err)
	}
}

// The subnet set is untimed. A row answering an earlier request can
// expire while a member's protection check waits for interface data.
func TestRepeatRangeMustStillBeLiveAfterMemberChecks(t *testing.T) {
	at := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	p := netip.MustParsePrefix("198.51.100.0/24")
	for _, path := range []string{"check", "forecast", "apply"} {
		t.Run(path, func(t *testing.T) {
			row := SubnetEntry{CIDR: p.String(), ExpiresAt: at.Add(time.Second)}
			f := newSubnetFixture(t, FirewallState{BlockedNet: []SubnetEntry{row}})
			f.nets = []netip.Prefix{p}
			m := f.prefixMember("act_repeat", p.String())
			m.Needed = at.Add(15 * time.Second)
			f.e.localAddrsLookup = func() ([]string, error) {
				f.at = row.ExpiresAt
				return nil, nil
			}
			members := []BlockMember{m}
			want := BlockCheck{Refusal: BlockRefusedPending}
			switch path {
			case "check":
				got, err := f.e.CheckBlockBatchEffects(members)
				if err != nil || len(got) != 1 || got[0] != want {
					t.Fatalf("check = %+v, %v, want an unlinked wait", got, err)
				}
			case "forecast":
				got, err := f.e.BlockAdmissionSnapshot(members, nil)
				if err != nil || len(got.Answers) != 1 || got.Answers[0].BlockCheck != want {
					t.Fatalf("forecast = %+v, %v, want an unlinked wait", got.Answers, err)
				}
			case "apply":
				got, err := f.e.ApplyBlockBatch(members)
				if err != nil || len(got) != 1 || got[0].Refusal != want.Refusal || got[0].Existing != want.Existing || got[0].Effect != BlockFailed || f.sends != 0 {
					t.Fatalf("apply = %+v, %v, sends %d, want an unlinked wait", got, err, f.sends)
				}
			}
		})
	}
}
