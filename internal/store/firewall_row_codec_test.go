package store

import (
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
	boltErrors "go.etcd.io/bbolt/errors"
)

func completeFirewallState() firewall.FirewallState {
	past := time.Date(2001, 2, 3, 4, 5, 6, 123456789, time.UTC)
	return firewall.FirewallState{
		Blocked: []firewall.BlockedEntry{
			{IP: "203.0.113.90", Reason: "expired", Source: "explicit", BlockedAt: past, ExpiresAt: past.Add(time.Hour)},
			{IP: "192.0.2.1", Reason: "permanent", BlockedAt: past},
		},
		BlockedNet: []firewall.SubnetEntry{{CIDR: "2001:db8::/64", Reason: "subnet", Source: "manual", BlockedAt: past, ExpiresAt: past.Add(2 * time.Hour)}},
		Allowed: []firewall.AllowedEntry{
			{IP: "198.51.100.2", Reason: "first", Source: "manual", Port: 443, ExpiresAt: past},
			{IP: "198.51.100.2", Reason: "second", Source: "system"},
			{IP: "198.51.100.2", Reason: "third", Source: "manual", Port: 80},
		},
		PortAllowed: []firewall.PortAllowEntry{{IP: "2001:db8::2", Port: 53, Proto: "udp", Reason: "resolver", Source: "explicit"}},
	}
}

func assertFirewallSnapshot(t *testing.T, s *FirewallDB, want firewall.FirewallState, revision uint64) {
	t.Helper()
	got, rev, err := s.ReadFirewallState()
	if err != nil || rev != revision || !reflect.DeepEqual(got, want) {
		t.Fatalf("snapshot = %#v, revision %d, error %v; want %#v, revision %d", got, rev, err, want, revision)
	}
}

func TestClosedFirewallDBReturnsOnlyAnError(t *testing.T) {
	s := openTestJournal(t, t.TempDir())
	if _, err := s.ReplaceFirewallState(0, completeFirewallState()); err != nil {
		t.Fatal(err)
	}
	if closeErr := s.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	got, rev, err := s.ReadFirewallState()
	if !errors.Is(err, boltErrors.ErrDatabaseNotOpen) || rev != 0 || !reflect.DeepEqual(got, firewall.FirewallState{}) {
		t.Fatalf("closed read: %#v, %d, %v", got, rev, err)
	}
	if rev, err := s.ReplaceFirewallState(1, firewall.FirewallState{}); !errors.Is(err, boltErrors.ErrDatabaseNotOpen) || rev != 0 {
		t.Fatalf("closed write: %d, %v", rev, err)
	}
}

func TestLossyRowsOfEveryListAreRefused(t *testing.T) {
	for _, field := range []string{"blocked reason", "allow source", "subnet reason", "port reason", "timestamp", "timestamp offset"} {
		t.Run(field, func(t *testing.T) {
			s := openTestJournal(t, t.TempDir())
			want := completeFirewallState()
			if _, err := s.ReplaceFirewallState(0, want); err != nil {
				t.Fatal(err)
			}
			next := completeFirewallState()
			switch field {
			case "blocked reason":
				next.Blocked[0].Reason = string([]byte{0xff})
			case "allow source":
				next.Allowed[0].Source = string([]byte{0xff})
			case "subnet reason":
				next.BlockedNet[0].Reason = string([]byte{0xff})
			case "port reason":
				next.PortAllowed[0].Reason = string([]byte{0xff})
			case "timestamp offset":
				next.Blocked[0].BlockedAt = time.Date(2001, 1, 1, 0, 0, 0, 0, time.FixedZone("historic", 61))
			case "timestamp":
				next.Blocked[0].BlockedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
			}
			if rev, err := s.ReplaceFirewallState(1, next); err == nil || rev != 0 {
				t.Fatalf("lossy replacement = %d, %v", rev, err)
			}
			assertFirewallSnapshot(t, s, want, 1)
		})
	}
}

func TestFirewallReadersSeeOneCommittedRevision(t *testing.T) {
	s := openTestJournal(t, t.TempDir())
	stateFor := func(revision uint64) firewall.FirewallState {
		state := completeFirewallState()
		reason := fmt.Sprintf("revision %d", revision)
		state.Blocked[0].Reason = reason
		state.BlockedNet[0].Reason = reason
		state.Allowed[0].Reason = reason
		state.PortAllowed[0].Reason = reason
		return state
	}
	if _, err := s.ReplaceFirewallState(0, stateFor(1)); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	ready := make(chan struct{}, 3)
	failures := make(chan error, 3)
	var readers sync.WaitGroup
	for range 3 {
		readers.Go(func() {
			ready <- struct{}{}
			for {
				select {
				case <-stop:
					return
				default:
				}
				got, revision, err := s.ReadFirewallState()
				if err != nil {
					failures <- err
					return
				}
				if !reflect.DeepEqual(got, stateFor(revision)) {
					failures <- fmt.Errorf("mixed snapshot at revision %d", revision)
					return
				}
			}
		})
	}
	for range 3 {
		<-ready
	}
	for revision := uint64(1); revision <= 30; revision++ {
		if _, err := s.ReplaceFirewallState(revision, stateFor(revision+1)); err != nil {
			t.Error(err)
			break
		}
	}
	close(stop)
	readers.Wait()
	close(failures)
	for err := range failures {
		t.Error(err)
	}
	assertFirewallSnapshot(t, s, stateFor(31), 31)
}

func TestFirewallRowsKeepValidUnicode(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{`{"reason":"\ud83d\ude00"}`, "\U0001f600"},
		{`{"reason":"\uD83D\uDE00"}`, "\U0001f600"},
		{`{"reason":"\\ud800"}`, `\ud800`},
		{`{"reason":"\\\ud83d\ude00"}`, "\\\U0001f600"},
		{`{"reason":"\ufffd"}`, "\ufffd"},
		{`{"reason":"\u0041"}`, "A"},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			got, err := decodeFirewallRow[firewall.PortAllowEntry]([]byte(tc.raw))
			if err != nil || got.Reason != tc.want {
				t.Fatalf("valid Unicode decode = %#v, %v; want reason %q", got, err, tc.want)
			}
		})
	}
}

func TestUndecodableFirewallRowsAreRefused(t *testing.T) {
	for _, raw := range []string{
		`{"port":"invalid"}`, `null`, `[]`, ``, "{\"reason\":\"\xff\"}",
		`{"reason":"\ud800"}`, `{"reason":"\udfff"}`,
		`{"reason":"\ud800\u0041"}`, `{"reason":"\ud800\\udc00"}`,
	} {
		if got, err := decodeFirewallRow[firewall.PortAllowEntry]([]byte(raw)); !errors.Is(err, firewall.ErrStateCorrupt) || got != (firewall.PortAllowEntry{}) {
			t.Errorf("%q = %#v, %v", raw, got, err)
		}
	}
}
