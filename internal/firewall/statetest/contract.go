// Package statetest checks that a firewall.StateStore keeps saved rows and
// the firewall clock exactly. Every implementation runs the same cases.
package statetest

import (
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/firewall"
)

// Open returns an empty store and a function that closes it and opens the
// same files again.
type Open func(t *testing.T) (s firewall.StateStore, reopen func() firewall.StateStore)

// Run runs every case on stores from open.
func Run(t *testing.T, open Open) {
	for _, c := range []struct {
		name string
		run  func(*testing.T, *store)
	}{
		{"never written", neverWritten},
		{"every field", everyField},
		{"replacements", replacements},
		{"empty lists", emptyLists},
		{"refused revisions", refusedRevisions},
		{"one concurrent writer wins", concurrentWriters},
		{"refuses a lossy row", lossyRows},
		{"callers own their slices", detached},
		{"clock", clock},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, reopen := open(t)
			c.run(t, &store{StateStore: s, reopen: reopen})
		})
	}
}

type store struct {
	firewall.StateStore
	reopen func() firewall.StateStore
}

// put is the only write here, so the call-site gate reviews one place.
func (s *store) put(expected uint64, state firewall.FirewallState) (uint64, error) {
	return s.ReplaceFirewallState(expected, state)
}

func (s *store) replace(t *testing.T, expected uint64, state firewall.FirewallState) {
	t.Helper()
	if rev, err := s.put(expected, state); err != nil || rev != expected+1 {
		t.Fatalf("replace at %d = %d, %v", expected, rev, err)
	}
}

// want checks the stored rows now and after the store was opened again.
func (s *store) want(t *testing.T, revision uint64, state firewall.FirewallState) {
	t.Helper()
	for _, when := range []string{"open", "reopened"} {
		if when == "reopened" {
			s.StateStore = s.reopen()
		}
		got, rev, err := s.ReadFirewallState()
		if err != nil || rev != revision {
			t.Fatalf("%s: read = revision %d, %v; want %d", when, rev, err, revision)
		}
		if !reflect.DeepEqual(got, state) {
			t.Fatalf("%s: rows = %+v\nwant %+v", when, got, state)
		}
		if rev, err = s.FirewallRevision(); err != nil || rev != revision {
			t.Fatalf("%s: revision = %d, %v; want %d", when, rev, err, revision)
		}
	}
}

func neverWritten(t *testing.T, s *store) {
	if _, rev, err := s.ReadFirewallState(); !errors.Is(err, firewall.ErrStateUninitialized) || rev != 0 {
		t.Fatalf("read = %d, %v", rev, err)
	}
	if rev, err := s.FirewallRevision(); !errors.Is(err, firewall.ErrStateUninitialized) || rev != 0 {
		t.Fatalf("revision = %d, %v", rev, err)
	}
	if rev, err := s.put(1, firewall.FirewallState{}); !errors.Is(err, firewall.ErrStateConflict) || rev != 0 {
		t.Fatalf("replace = %d, %v", rev, err)
	}
	// No rows is a saved state of its own.
	s.replace(t, 0, firewall.FirewallState{})
	s.want(t, 1, firewall.FirewallState{})
}

// fill sets every field below v. A field of a kind it does not know fails,
// so a new one cannot be left out of the round trip.
func fill(t *testing.T, v reflect.Value, n *int) {
	t.Helper()
	*n++
	if v.Type() == reflect.TypeFor[time.Time]() {
		at := time.Date(2001, 2, 3, 4, 5, 6, 123456789, time.UTC).Add(time.Duration(*n) * time.Hour)
		v.Set(reflect.ValueOf(at))
		return
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString(fmt.Sprintf("value %d <&> \u00e9", *n))
	case reflect.Int:
		v.SetInt(int64(*n))
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() { // the others are never saved
				fill(t, v.Field(i), n)
			}
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 2, 2))
		for i := range v.Len() {
			fill(t, v.Index(i), n)
		}
	default:
		t.Fatalf("no sample value for a %s field", v.Type())
	}
}

func everyField(t *testing.T, s *store) {
	var state firewall.FirewallState
	n := 0
	fill(t, reflect.ValueOf(&state).Elem(), &n)
	// Each flag is also stored alone: two that share a name would hide.
	state.Blocked[1].Unverified = false
	state.BlockedNet[1].Automatic = false
	s.replace(t, 0, state)
	s.want(t, 1, state)
}

// Sample is a state with the shapes old files hold: several rows for one
// address, no address, expired rows, held rows and other time offsets.
func Sample() firewall.FirewallState {
	past := time.Date(2001, 2, 3, 4, 5, 6, 123456789, time.UTC)
	return firewall.FirewallState{
		Blocked: []firewall.BlockedEntry{
			{IP: "203.0.113.90", Reason: "expired", Source: "explicit", BlockedAt: past, ExpiresAt: past.Add(time.Hour)},
			{IP: "192.0.2.1", Reason: "permanent", BlockedAt: past},
			{IP: "192.0.2.1", Reason: "same address again", BlockedAt: past, Unverified: true, ActionID: "act_one"},
			{Reason: "no address", BlockedAt: past},
			{IP: "192.0.2.7", Reason: "held", BlockedAt: past, ExpiresAt: past.Add(time.Hour), Held: firewall.HeldStamp{At: past, Until: past.Add(2 * time.Hour)}},
			{IP: "192.0.2.8", Reason: "held, own deadline", BlockedAt: past, Held: firewall.HeldStamp{At: past}},
		},
		BlockedNet: []firewall.SubnetEntry{
			{CIDR: "2001:db8::/64", Reason: "subnet", Source: "manual", BlockedAt: past, ExpiresAt: past.Add(2 * time.Hour), Unverified: true},
		},
		Allowed: []firewall.AllowedEntry{
			{IP: "198.51.100.2", Reason: "first", Source: "manual", Port: 443, ExpiresAt: past},
			{IP: "198.51.100.2", Reason: "second", Source: "system"},
			{IP: "198.51.100.2", Reason: "third", Source: "manual", Port: 80},
		},
		PortAllowed: []firewall.PortAllowEntry{
			{IP: "2001:db8::2", Port: 53, Proto: "udp", Reason: "resolver", Source: "explicit"},
			{IP: "2001:db8::2", Port: 53, Proto: "tcp", Reason: "resolver"},
		},
	}
}

func replacements(t *testing.T, s *store) {
	row := func(ip string) firewall.BlockedEntry { return firewall.BlockedEntry{IP: ip, Reason: "row " + ip} }
	a, b, c, d := row("192.0.2.1"), row("192.0.2.2"), row("192.0.2.3"), row("192.0.2.4")
	changed := b
	changed.Reason = "changed"
	nameless := firewall.BlockedEntry{Reason: "no address"}
	var rev uint64
	for _, step := range []struct {
		name string
		rows []firewall.BlockedEntry
	}{
		{"first", []firewall.BlockedEntry{a, b, c}},
		{"same", []firewall.BlockedEntry{a, b, c}},
		{"changed in place", []firewall.BlockedEntry{a, changed, c}},
		{"added at the end", []firewall.BlockedEntry{a, changed, c, d}},
		{"first removed", []firewall.BlockedEntry{changed, c, d}},
		{"middle removed", []firewall.BlockedEntry{changed, d}},
		{"last removed", []firewall.BlockedEntry{changed}},
		{"added in the middle", []firewall.BlockedEntry{changed, a}},
		{"added in front", []firewall.BlockedEntry{c, changed, d, a}},
		{"reversed", []firewall.BlockedEntry{a, d, changed, c}},
		{"moved to the end", []firewall.BlockedEntry{d, changed, c, a}},
		{"removed and added at once", []firewall.BlockedEntry{changed, a, b}},
		{"duplicates", []firewall.BlockedEntry{changed, b, b, nameless, a, nameless}},
		{"one duplicate less", []firewall.BlockedEntry{b, nameless, a, nameless}},
		{"all replaced", []firewall.BlockedEntry{c, d}},
		{"cleared", []firewall.BlockedEntry{}},
		{"added after clearing", []firewall.BlockedEntry{a}},
	} {
		state := Sample()
		state.Blocked = step.rows
		if got, err := s.put(rev, state); err != nil || got != rev+1 {
			t.Fatalf("%s: replace = %d, %v", step.name, got, err)
		}
		rev++
		t.Log(step.name)
		s.want(t, rev, state)
	}
}

func emptyLists(t *testing.T, s *store) {
	s.replace(t, 0, Sample())
	mixed := firewall.FirewallState{Blocked: []firewall.BlockedEntry{}, Allowed: []firewall.AllowedEntry{}}
	s.replace(t, 1, mixed)
	s.want(t, 2, mixed)
	s.replace(t, 2, firewall.FirewallState{})
	s.want(t, 3, firewall.FirewallState{})
}

func refusedRevisions(t *testing.T, s *store) {
	s.replace(t, 0, Sample())
	for _, expected := range []uint64{0, 2, ^uint64(0)} {
		rev, err := s.put(expected, firewall.FirewallState{})
		if rev != 0 || !errors.Is(err, firewall.ErrStateConflict) || errors.Is(err, firewall.ErrStateCommitUncertain) {
			t.Fatalf("replace at %d = %d, %v", expected, rev, err)
		}
	}
	s.want(t, 1, Sample())
}

func concurrentWriters(t *testing.T, s *store) {
	s.replace(t, 0, Sample())
	const writers = 8
	var wg sync.WaitGroup
	states := make([]firewall.FirewallState, writers)
	errs := make([]error, writers)
	for i := range writers {
		wg.Go(func() {
			states[i] = Sample()
			states[i].Allowed[0].Port = 1000 + i
			_, errs[i] = s.put(1, states[i])
		})
	}
	wg.Wait()
	winner := -1
	for i, err := range errs {
		switch {
		case err == nil && winner < 0:
			winner = i
		case err == nil:
			t.Fatalf("writers %d and %d both replaced revision 1", winner, i)
		case !errors.Is(err, firewall.ErrStateConflict):
			t.Fatalf("writer %d: %v", i, err)
		}
	}
	if winner < 0 {
		t.Fatal("no writer succeeded")
	}
	s.want(t, 2, states[winner])
}

// JSON replaces invalid text and rounds offsets to minutes. Such a row is
// refused, so what is saved is what was asked for.
func lossyRows(t *testing.T, s *store) {
	s.replace(t, 0, Sample())
	bad := string([]byte{0xff})
	odd := time.Date(2001, 1, 1, 0, 0, 0, 0, time.FixedZone("historic", 61))
	for name, change := range map[string]func(*firewall.FirewallState){
		"blocked reason": func(st *firewall.FirewallState) { st.Blocked[0].Reason = bad },
		"blocked action": func(st *firewall.FirewallState) { st.Blocked[1].ActionID = bad },
		"subnet action":  func(st *firewall.FirewallState) { st.BlockedNet[0].ActionID = bad },
		"allow source":   func(st *firewall.FirewallState) { st.Allowed[0].Source = bad },
		"port protocol":  func(st *firewall.FirewallState) { st.PortAllowed[0].Proto = bad },
		"blocked offset": func(st *firewall.FirewallState) { st.Blocked[0].BlockedAt = odd },
		"held offset":    func(st *firewall.FirewallState) { st.Blocked[4].Held.Until = odd },
		"omitted offset": func(st *firewall.FirewallState) {
			st.Blocked[4].Held.Until = time.Time{}.In(time.FixedZone("east", 3600))
		},
		"year past 9999": func(st *firewall.FirewallState) {
			st.BlockedNet[0].ExpiresAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
		},
		"allow, new row":  func(st *firewall.FirewallState) { st.Allowed = append(st.Allowed, firewall.AllowedEntry{Reason: bad}) },
		"in several rows": func(st *firewall.FirewallState) { st.Blocked[0].Reason, st.PortAllowed[1].Reason = bad, bad },
	} {
		next := Sample()
		change(&next)
		rev, err := s.put(1, next)
		if err == nil || rev != 0 || errors.Is(err, firewall.ErrStateCommitUncertain) {
			t.Fatalf("%s: replace = %d, %v", name, rev, err)
		}
	}
	s.want(t, 1, Sample())
}

func detached(t *testing.T, s *store) {
	in := Sample()
	s.replace(t, 0, in)
	in.Blocked[0].Reason = "changed by the writer"
	got, _, err := s.ReadFirewallState()
	if err != nil {
		t.Fatal(err)
	}
	got.Allowed[0].Reason = "changed by a reader"
	_ = append(got.Blocked[:1], firewall.BlockedEntry{IP: "192.0.2.99"})
	s.want(t, 1, Sample())
}

func clock(t *testing.T, s *store) {
	if ck, err := s.ReadLeaseCheckpoint(); err != nil || ck != nil {
		t.Fatalf("checkpoint before any = %+v, %v", ck, err)
	}
	want := firewall.LeaseCheckpoint{Lease: time.Date(2026, 1, 2, 3, 4, 5, 678901234, time.UTC), BootID: "boot", SinceBoot: 90 * time.Second}
	check := func() {
		t.Helper()
		for range 2 {
			ck, err := s.ReadLeaseCheckpoint()
			if err != nil || ck == nil || *ck != want {
				t.Fatalf("checkpoint = %+v, %v; want %+v", ck, err, want)
			}
			s.StateStore = s.reopen()
		}
	}
	// The clock is saved before the first rows are.
	if err := s.SaveLeaseCheckpoint(want); err != nil {
		t.Fatal(err)
	}
	check()
	if _, _, err := s.ReadFirewallState(); !errors.Is(err, firewall.ErrStateUninitialized) {
		t.Fatalf("saving the clock made rows: %v", err)
	}
	s.replace(t, 0, Sample())
	check()
	want.Lease, want.BootID, want.SinceBoot = want.Lease.Add(time.Hour), "other boot", 0
	if err := s.SaveLeaseCheckpoint(want); err != nil {
		t.Fatal(err)
	}
	check()
	s.want(t, 1, Sample())
}
