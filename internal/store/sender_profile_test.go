package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"

	bolt "go.etcd.io/bbolt"
)

func TestSenderProfile_RollbackReadsDailyHistory(t *testing.T) {
	for _, days := range []map[string]*SenderDay{
		{},
		{"2026-03-10": {Sends: 1, Countries: []string{"DE"}}},
	} {
		p := SenderProfile{Days: days, Countries: map[string]string{"US": "2026-02-01"}}
		data, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		// The previous daemon used the default JSON decoder and only read days.
		var legacy struct {
			Days map[string]*SenderDay `json:"days"`
		}
		if err := json.Unmarshal(data, &legacy); err != nil || !reflect.DeepEqual(days, legacy.Days) {
			t.Fatalf("legacy reader got days %+v, error %v; want %+v", legacy.Days, err, days)
		}
	}
}

func TestSenderProfile_SetAndGet(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	want := SenderProfile{Days: map[string]*SenderDay{
		"2026-01-09": {Sends: 12, IPs: []string{"203.0.113.5", "203.0.113.9"}, MaxHourIPs: 2, Countries: []string{"RO"}, Recipients: []string{"a@example.net"}, SingleRecipients: []string{"a@example.net"}},
		"2026-01-10": {Sends: 1, IPs: []string{"198.51.100.7"}, MaxHourIPs: 1, Countries: []string{"DE"}, Recipients: []string{"b@example.org", "c@example.org"}},
	}}
	if setErr := db.SetSenderProfile("user@example.com", want); setErr != nil {
		t.Fatalf("SetSenderProfile: %v", setErr)
	}
	got, err := db.GetSenderProfile("user@example.com")
	if err != nil {
		t.Fatalf("GetSenderProfile: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", got, want)
	}
}

func TestSenderProfile_NotFound(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	got, err := db.GetSenderProfile("nobody@example.com")
	if err != nil || got.Days != nil {
		t.Fatalf("missing profile returned err=%v %+v", err, got)
	}
}

// Rewriting entries while walking the bucket spans several leaf pages here,
// which is where a cursor invalidated by its own writes skips or repeats keys.
func TestSenderProfile_PruneRewritesEveryMailboxAcrossPages(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	const mailboxes = 400
	recipients := make([]string, 40)
	for i := range recipients {
		recipients[i] = fmt.Sprintf("recipient-%02d@example.net", i)
	}
	for i := 0; i < mailboxes; i++ {
		p := SenderProfile{Days: map[string]*SenderDay{
			"2026-01-01": {Sends: 1, Recipients: recipients},
			"2026-01-05": {Sends: 2, Recipients: recipients},
		}}
		if i%3 == 0 {
			delete(p.Days, "2026-01-05")
		}
		if setErr := db.SetSenderProfile(fmt.Sprintf("user%03d@example.com", i), p); setErr != nil {
			t.Fatal(setErr)
		}
	}
	if pruneErr := db.PruneSenderProfiles("2026-01-02", "2026-01-02"); pruneErr != nil {
		t.Fatal(pruneErr)
	}
	for i := 0; i < mailboxes; i++ {
		user := fmt.Sprintf("user%03d@example.com", i)
		p, getErr := db.GetSenderProfile(user)
		if getErr != nil {
			t.Fatal(getErr)
		}
		if i%3 == 0 {
			if p.Days != nil {
				t.Fatalf("%s: fully expired profile survived: %+v", user, p)
			}
			continue
		}
		if len(p.Days) != 1 || p.Days["2026-01-05"] == nil || p.Days["2026-01-05"].Sends != 2 {
			t.Fatalf("%s: pruning skipped or damaged the entry: %+v", user, p)
		}
	}
}

func TestSenderProfile_PruneAdjacentMailboxes(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	for i := 0; i < 6; i++ {
		user := fmt.Sprintf("user%d@example.com", i)
		p := SenderProfile{Days: map[string]*SenderDay{"2026-01-01": {Sends: 1}}}
		if setErr := db.SetSenderProfile(user, p); setErr != nil {
			t.Fatal(setErr)
		}
	}
	if pruneErr := db.PruneSenderProfiles("2026-01-02", "2026-01-02"); pruneErr != nil {
		t.Fatal(pruneErr)
	}
	for i := 0; i < 6; i++ {
		user := fmt.Sprintf("user%d@example.com", i)
		p, getErr := db.GetSenderProfile(user)
		if getErr != nil || p.Days != nil {
			t.Fatalf("expired mailbox %s survived pruning: %+v, %v", user, p, getErr)
		}
	}
}

// Countries outlive the daily baseline so a monthly sender's country stays
// known; each keeps the last day it was seen until its own cutoff.
func TestSenderProfile_PruneKeepsExpiredDayCountries(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	profiles := map[string]SenderProfile{
		"mixed@example.com": {
			Days: map[string]*SenderDay{
				"2026-01-01": {Sends: 1, Countries: []string{"US"}},
				"2026-01-03": {Sends: 1, Countries: []string{"US", "DE"}},
				"2026-01-05": {Sends: 1, Countries: []string{"RO"}},
			},
			Countries: map[string]string{"FR": "2025-10-01", "IT": "2025-12-01", "DE": "2025-12-20"},
		},
		"countries-only@example.com": {Days: map[string]*SenderDay{"2026-01-01": {Sends: 1, Countries: []string{"US"}}}},
		"forgotten@example.com":      {Countries: map[string]string{"FR": "2025-10-01"}},
	}
	for user, p := range profiles {
		if setErr := db.SetSenderProfile(user, p); setErr != nil {
			t.Fatal(setErr)
		}
	}
	if pruneErr := db.PruneSenderProfiles("2026-01-04", "2025-11-01"); pruneErr != nil {
		t.Fatal(pruneErr)
	}

	mixed, err := db.GetSenderProfile("mixed@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(mixed.Days) != 1 || mixed.Days["2026-01-05"] == nil {
		t.Fatalf("expired days must leave the daily history: %+v", mixed.Days)
	}
	want := map[string]string{"US": "2026-01-03", "DE": "2026-01-03", "IT": "2025-12-01"}
	if fmt.Sprint(mixed.Countries) != fmt.Sprint(want) {
		t.Fatalf("countries = %v, want %v", mixed.Countries, want)
	}

	only, err := db.GetSenderProfile("countries-only@example.com")
	if err != nil || len(only.Days) != 0 || only.Countries["US"] != "2026-01-01" {
		t.Fatalf("a profile with remembered countries must survive its last day: %+v, %v", only, err)
	}
	gone, err := db.GetSenderProfile("forgotten@example.com")
	if err != nil || gone.Days != nil || gone.Countries != nil {
		t.Fatalf("a profile with nothing left must be removed: %+v, %v", gone, err)
	}
}

func TestSenderProfile_ForgetKeepsOnlyActivity(t *testing.T) {
	p := SenderProfile{
		Days: map[string]*SenderDay{
			"2026-03-01": {Sends: 2, IPs: []string{"203.0.113.5"}, MaxHourIPs: 1, Countries: []string{"RO"}, Recipients: []string{"a@example.net"}},
			"2026-03-05": {Sends: 50, IPs: []string{"198.51.100.7"}, MaxHourIPs: 1, Countries: []string{"US"},
				Recipients: []string{"b@example.net"}, SingleRecipients: []string{"b@example.net"}},
			"2026-03-06": nil,
		},
		Countries: map[string]string{"DE": "2026-02-01", "US": "2026-03-05", "FR": "2026-03-07"},
	}
	p.Forget("2026-03-05")
	want := SenderProfile{
		Days: map[string]*SenderDay{
			"2026-03-01": {Sends: 2, IPs: []string{"203.0.113.5"}, MaxHourIPs: 1, Countries: []string{"RO"}, Recipients: []string{"a@example.net"}},
			"2026-03-05": {Sends: 50},
			"2026-03-06": nil,
		},
		Countries: map[string]string{"DE": "2026-02-01"},
	}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("Forget(2026-03-05) = %+v, want %+v", p, want)
	}
}

func TestSenderProfile_PruneIsolatesDamagedRow(t *testing.T) {
	db := openTestDB(t)
	if err := db.SetSenderProfile("z@example.com", SenderProfile{Days: map[string]*SenderDay{"2026-01-01": {Sends: 1}}}); err != nil {
		t.Fatal(err)
	}
	if err := db.bolt.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(senderProfileBucket)).Put([]byte("a@example.com"), []byte("{"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.PruneSenderProfiles("2026-01-02", "2026-01-02"); !errors.Is(err, ErrDamagedRow) {
		t.Fatalf("prune error = %v, want ErrDamagedRow", err)
	}
	if p, err := db.GetSenderProfile("z@example.com"); err != nil || p.Days != nil {
		t.Fatalf("expired profile survived beside a damaged one: %+v, %v", p, err)
	}
	if _, err := db.GetSenderProfile("a@example.com"); err == nil {
		t.Fatal("prune replaced unreadable history with a fresh baseline")
	}
}
