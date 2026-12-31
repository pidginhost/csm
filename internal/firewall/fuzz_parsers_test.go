//go:build linux

package firewall

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// A damaged legacy file cannot yield partial rows. Every successful read
// must be possible to commit and copy again with an intact stamp.
func FuzzFirewallCopies(f *testing.F) {
	state, err := EncodeStateCopy(copySample(), "sample", 1)
	if err != nil {
		f.Fatal(err)
	}
	clock, err := EncodeLeaseCopy(LeaseCheckpoint{Lease: time.Unix(42, 0).UTC(), BootID: "boot"}, "sample", 1)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(state)
	f.Add(clock)
	f.Add([]byte(`{"blocked":[{"ip":"192.0.2.1"}],"copy":{"revision":"bad"}}`))
	f.Add([]byte(`{"blocked":[{},`))
	f.Add([]byte(`{"blocked":[{"expires_at":"2026-01-02T03:04:05+24:00"}]}`))
	f.Add([]byte(`{"lease":"2026-01-02T03:04:05+24:00","boot_id":"boot"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		checkFirewallCopy(t, data, DecodeStateFile, EncodeStateCopy)
		checkFirewallCopy(t, data, DecodeLeaseFile, EncodeLeaseCopy)
	})
}

func checkFirewallCopy[T any](t *testing.T, data []byte, decode func([]byte) (T, *CopyStamp, error), encode func(T, string, uint64) ([]byte, error)) {
	t.Helper()
	got, stamp, err := decode(data)
	if err != nil {
		if stamp != nil || !reflect.ValueOf(got).IsZero() {
			t.Fatal("damaged file returned partial content")
		}
		return
	}
	encoded, err := encode(got, "next", 2)
	if err != nil {
		t.Fatalf("accepted data cannot be saved: %v", err)
	}
	again, next, err := decode(encoded)
	if err != nil || next == nil || next.Store != "next" || next.Revision != 2 || mustJSON(t, again) != mustJSON(t, got) {
		t.Fatalf("copy lost data or its stamp: %v", err)
	}
	if stamp != nil && (stamp.Store == "" || stamp.Revision == 0 || stamp.SHA256 != next.SHA256) {
		t.Fatal("accepted a stamp for different content")
	}
}

// Whatever one member holds, it cannot change the answer for valid members
// around it.
func FuzzCheckBlockBatchIsolatesMembers(f *testing.F) {
	f.Add("act_x", "203.0.113.99", "reason", int64(time.Hour), uint8(0))
	f.Add("", "", "", int64(0), uint8(1))
	f.Add("act_v4", "::ffff:203.0.113.20", "\x00", int64(-1), uint8(0))
	f.Add("act_v4", "2001:db8::20", strings.Repeat("r", 300), int64(time.Microsecond), uint8(1))
	f.Add("act_y", "198.51.100.1", "\xff", int64(1<<62), uint8(0))
	f.Add("act_v4", "203.0.113.20", "reason", int64(time.Hour), uint8(0))
	f.Fuzz(func(t *testing.T, action, ip, reason string, ttl int64, at uint8) {
		fx := newBatchFixture(t, FirewallState{})
		v4, v6 := fx.member("act_v4", "203.0.113.20"), fx.member("act_v6", "2001:db8::20")
		odd := BlockMember{Action: action, IP: ip, Reason: reason, ExpiresAt: fx.at.Add(time.Duration(ttl))}
		members := []BlockMember{v4, v6}
		pos := int(at) % 3
		members = append(members[:pos], append([]BlockMember{odd}, members[pos:]...)...)
		got, err := fx.e.CheckBlockBatch(members)
		if err != nil {
			t.Fatal(err)
		}
		seenIP, seenAction := map[string]bool{}, map[string]bool{}
		for i, member := range members {
			isolated, err := fx.e.CheckBlockBatch([]BlockMember{member})
			if err != nil {
				t.Fatal(err)
			}
			want := isolated[0]
			if want == "" && (seenIP[member.IP] || seenAction[member.Action]) {
				want = BlockRefusedDuplicate
			}
			if got[i] != want {
				t.Fatalf("member %d refused %q, want isolated/collision answer %q next to %+v", i, got[i], want, odd)
			}
			if want == "" {
				seenIP[member.IP], seenAction[member.Action] = true, true
			}
		}
	})
}
