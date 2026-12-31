package geoip

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// A reload unmaps the files that lookups on other goroutines read from.
func TestLookupsDuringReloads(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"GeoLite2-City.mmdb", "GeoLite2-ASN.mmdb"} {
		data, err := os.ReadFile(filepath.Join("../../cmd/csm/testdata/geoip", name))
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	db := Open(InProcess{}, dir)
	if db == nil {
		t.Fatal("the test databases did not open")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"name":"TEST-NET","country":"RO"}`))
	}))
	defer server.Close()
	previous := rdapBaseURL
	rdapBaseURL = server.URL + "/"
	defer func() { rdapBaseURL = previous }()
	addresses := []string{"198.51.100.7", "203.0.113.9", "192.0.2.1", "2001:db8::1"}
	want := make(map[string]Info)
	for _, ip := range addresses {
		want[ip] = db.Lookup(ip)
	}
	if known := want["192.0.2.1"]; known.Country == "" || known.ASN == 0 {
		t.Fatalf("the test databases know only %+v", known)
	}
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Go(func() {
			for i := range 200 {
				ip := addresses[(worker+i)%len(addresses)]
				if got := db.Lookup(ip); got != want[ip] {
					t.Errorf("%s = %+v, want %+v", ip, got, want[ip])
				}
				if got := db.LookupWithRDAP(ip); got.ASN != want[ip].ASN || got.RDAPName != "TEST-NET" {
					t.Errorf("%s = %+v", ip, got)
				}
			}
		})
	}
	for range 50 {
		if err := db.Reload(); err != nil {
			t.Error(err)
		}
	}
	wg.Wait()
	db.Close()
}
