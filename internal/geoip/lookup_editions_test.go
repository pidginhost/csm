package geoip

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/geoip/geoiptest"
)

func TestLookupReadsEveryOfferedEdition(t *testing.T) {
	asn, err := os.ReadFile("../../cmd/csm/testdata/geoip/GeoLite2-ASN.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	country := func(code string) []byte {
		return geoiptest.Database(t, map[string][]string{code: {"192.0.2.0/24"}})
	}
	free, commercial := KnownEditions()
	for _, edition := range append(free, commercial...) {
		t.Run(edition, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name string, data []byte) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, name+".mmdb"), data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			isASN := edition == "GeoLite2-ASN" || edition == "GeoIP2-ISP"
			if isASN {
				write(edition, asn)
			} else {
				write(edition, country("RO"))
			}
			db := Open(InProcess{}, dir, edition)
			if db == nil {
				t.Fatal("the downloaded database is not used")
			}
			defer db.Close()
			if got := db.Lookup("192.0.2.1"); isASN && got.ASN == 0 || !isASN && got.Country != "RO" {
				t.Fatalf("lookup = %+v", got)
			}
			if isASN {
				return
			}
			write(edition, country("DE"))
			if err := db.Reload(); err != nil {
				t.Fatal(err)
			}
			if got := db.Lookup("192.0.2.1"); got.Country != "DE" {
				t.Fatalf("lookup after an update = %+v", got)
			}
		})
	}
}

func TestLookupEditionChoice(t *testing.T) {
	dir := t.TempDir()
	write := func(edition string, code string) {
		t.Helper()
		data := []byte("damaged")
		if code != "" {
			data = geoiptest.Database(t, map[string][]string{code: {"192.0.2.0/24"}})
		}
		if err := os.WriteFile(filepath.Join(dir, edition+".mmdb"), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want string, editions ...string) {
		t.Helper()
		db := Open(InProcess{}, dir, editions...)
		defer db.Close()
		if got := db.Lookup("192.0.2.1").Country; got != want {
			t.Errorf("editions %v: country %q, want %q", editions, got, want)
		}
	}
	write("GeoLite2-Country", "AA")
	write("GeoLite2-City", "BB")
	write("GeoIP2-City", "CC")
	check("CC")
	check("CC", "GeoLite2-City", "GeoIP2-City")
	check("BB", "GeoLite2-City") // the paid one is no longer updated
	check("AA", "GeoLite2-Country")
	check("CC", "GeoLite2-ASN")
	write("GeoIP2-City", "")
	check("BB", "GeoIP2-City")
}
