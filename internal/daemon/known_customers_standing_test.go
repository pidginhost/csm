package daemon

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func TestKnownCustomersExpiredStandingReleasesAccount(t *testing.T) {
	now := time.Now()
	const ip = "192.0.2.1"
	for _, path := range []string{"purge", "load", "merge", "note"} {
		t.Run(path, func(t *testing.T) {
			k, clock := knownCustomersAt(now)
			k.NoteTrusted(ip, knownCustomerIMAP, "alice", now, syslogFed)
			clock.advance(time.Hour)
			k.Note(ip, knownCustomerFTP, "bob", clock.Now(), syslogFed)
			saved, _ := k.Changes()
			clock.advance(knownCustomerTTL - time.Hour)
			switch path {
			case "load":
				k = newKnownCustomers(clock.Now)
				k.Load(saved)
			case "merge":
				k.Load(saved)
			case "note":
				k.Note(ip, knownCustomerFTP, "bob", clock.Now(), syslogFed)
			case "purge":
				k.Purge()
			}
			if _, indexed := k.mailGroups["alice"]; indexed {
				t.Error("expired login still holds an account slot")
			}
			if got := mustLookup(t, k, ip); got.Account != "bob" {
				t.Errorf("live FTP summary = %+v", got)
			}
			upserts, deletes := k.Changes()
			if c, ok := upserts[ip]; !ok || c.Kind != knownCustomerFTP || !c.MailAt.IsZero() || c.MailAccount != "" || c.MailAccountKept || len(deletes) != 0 {
				t.Errorf("expired login changes = %v, %v; want the live summary alone", upserts, deletes)
			}
		})
	}
}

func TestKnownCustomersMappedPrefixStanding(t *testing.T) {
	now := time.Now()
	k, _ := knownCustomersAt(now)
	k.NoteTrusted("192.0.2.7", knownCustomerIMAP, "alice", now, syslogFed)
	k.NoteTrusted("198.51.100.7", knownCustomerIMAP, "bob", now, syslogFed)
	for prefix, want := range map[string]string{
		"::ffff:192.0.2.7/128": "alice",
		"::ffff:192.0.2.8/120": "alice",
		"::ffff:192.0.2.8/128": "",
		"::ffff:192.0.2.7/95":  "",
	} {
		if got, ok := k.StandingWithin(netip.MustParsePrefix(prefix)); got != want || ok != (want != "") {
			t.Errorf("StandingWithin(%s) = %q, %v; want %q", prefix, got, ok, want)
		}
	}
}

func TestKnownCustomersEvictionsReleaseStanding(t *testing.T) {
	now := time.Now()
	k, _ := knownCustomersAt(now)
	for i := 1; i <= maxKnownCustomerIPsPerAccount+1; i++ {
		ip := fmt.Sprintf("203.0.113.%d", i)
		at := now.Add(time.Duration(i-maxKnownCustomerIPsPerAccount-1) * time.Minute)
		k.NoteTrusted(ip, knownCustomerIMAP, fmt.Sprintf("user%d", i), at, syslogFed)
		k.Note(ip, knownCustomerFTP, "shared", at, syslogFed)
	}
	// The shared summary group evicted its oldest entry. Trimming the
	// syslog half next must release the second entry's trusted account.
	k.evictLocked(true, 1)
	if len(k.mailGroups) != maxKnownCustomerIPsPerAccount-1 {
		t.Fatalf("eviction left %d trusted accounts", len(k.mailGroups))
	}
	for i := 3; i <= maxKnownCustomerIPsPerAccount+1; i++ {
		addr := netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", i))
		account := fmt.Sprintf("user%d", i)
		group := k.mailGroups[account]
		if _, indexed := group[addr]; !indexed || len(group) != 1 {
			t.Errorf("trusted account %s holds %v", account, group)
		}
	}
}
