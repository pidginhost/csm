package geoip

import (
	"net/netip"
	"testing"
)

func FuzzDatabaseLookup(f *testing.F) {
	db := Open(InProcess{}, "../../cmd/csm/testdata/geoip")
	if db == nil {
		f.Fatal("missing test database")
	}
	f.Cleanup(db.Close)
	f.Add("192.0.2.1")
	f.Add("bad")
	f.Fuzz(func(t *testing.T, ip string) {
		got := db.Lookup(ip)
		if got.IP != ip {
			t.Fatalf("address changed to %q", got.IP)
		}
		if _, err := netip.ParseAddr(ip); err != nil && got != (Info{IP: ip}) {
			t.Fatal("invalid address produced a location")
		}
		if ip == "192.0.2.1" && (got.Country == "" || got.ASN == 0) {
			t.Fatal("missing fixture location")
		}
	})
}
