package geoip

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/geoip/geoiptest"
)

func TestCountryRangesFromDatabase(t *testing.T) {
	db := geoiptest.Database(t, map[string][]string{
		// Neighbours differ in their city; only the first two make a larger range.
		"RO": {"192.0.2.0/26", "192.0.2.64/26", "192.0.2.128/26", "2001:db8:1::/48"},
		"DE": {"198.51.100.0/24"},
		"":   {"203.0.113.0/24"},
	})
	var out bytes.Buffer
	when, err := WriteCountryRanges(&out, db, []string{"ro", "FR"})
	if err != nil {
		t.Fatal(err)
	}
	if when.Unix() != 1_790_000_000 {
		t.Errorf("built %s", when)
	}
	const want = "RO 192.0.2.0/25\nRO 192.0.2.128/26\nRO 2001:db8:1::/48\n"
	if out.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out.String(), want)
	}
	ranges, err := ParseCountryRanges(out.Bytes(), []string{"ro", "FR"})
	if err != nil || len(ranges) != 1 || len(ranges["RO"]) != 3 {
		t.Fatalf("read back %v, %v", ranges, err)
	}
}

// Some databases give reserved space a country. Blocking that country would
// cut off loopback, private networks and IPv6 neighbour discovery.
func TestCountryRangesLeaveOutReservedSpace(t *testing.T) {
	reserved := []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3", "4000::/2", "8000::/1"}
	db := geoiptest.Database(t, map[string][]string{"RO": append([]string{"192.0.2.0/24", "2001:db8::/32"}, reserved...)})
	var out bytes.Buffer
	if _, err := WriteCountryRanges(&out, db, []string{"RO"}); err != nil {
		t.Fatal(err)
	}
	if want := "RO 192.0.2.0/24\nRO 2001:db8::/32\n"; out.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", out.String(), want)
	}
	for _, r := range append(reserved, "10.1.0.0/16", "fe80::/10", "::1/128", "8.0.0.0/5", "2000::/2") {
		if got, err := ParseCountryRanges([]byte("RO "+r+"\n"), []string{"RO"}); err == nil {
			t.Errorf("%s: accepted as %v", r, got)
		}
	}
}

func TestCountryRangesDamagedDatabase(t *testing.T) {
	db := geoiptest.Database(t, map[string][]string{"RO": {"192.0.2.0/24"}})
	for name, data := range map[string][]byte{"empty": nil, "cut": db[:len(db)/2], "not one": []byte("<html>")} {
		if _, err := WriteCountryRanges(&bytes.Buffer{}, data, []string{"RO"}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseCountryRangesRefuses(t *testing.T) {
	for name, text := range map[string]string{
		"other country":   "DE 192.0.2.0/24\n",
		"lower case":      "ro 192.0.2.0/24\n",
		"cut":             "RO 192.0.2.0/24",
		"no range":        "RO\n",
		"address":         "RO 192.0.2.1\n",
		"host bits":       "RO 192.0.2.1/24\n",
		"noncanonical":    "RO 2001:DB8::/32\n",
		"everything":      "RO 0.0.0.0/0\n",
		"everything IPv6": "RO ::/0\n",
		"mapped":          "RO ::ffff:192.0.2.0/120\n",
		"twice":           "RO 192.0.2.0/24\nRO 192.0.2.0/24\n",
		"overlap":         "RO 192.0.2.0/24\nRO 192.0.2.128/25\n",
		"order":           "RO 198.51.100.0/24\nRO 192.0.2.0/24\n",
		"family order":    "RO 2001:db8::/32\nRO 192.0.2.0/24\n",
		"empty line":      "\n",
		"long":            "RO " + strings.Repeat("0", 100) + "\n",
	} {
		if got, err := ParseCountryRanges([]byte(text), []string{"RO"}); err == nil {
			t.Errorf("%s: accepted as %v", name, got)
		}
	}
}

func TestCountryDatabaseChoice(t *testing.T) {
	dir := t.TempDir()
	write := func(edition, body string) {
		if err := os.WriteFile(filepath.Join(dir, edition+".mmdb"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want string, editions ...string) {
		t.Helper()
		if want != "" {
			want = filepath.Join(dir, want+".mmdb")
		}
		if got := CountryDatabase(dir, editions); got != want {
			t.Errorf("%v: got %q, want %q", editions, got, want)
		}
	}
	write("GeoLite2-ASN", "x")
	write("GeoLite2-Country", "")
	check("", "GeoLite2-City", "GeoLite2-ASN")
	write("GeoLite2-City", "x")
	check("GeoLite2-City", "GeoLite2-Country", "GeoLite2-City")
	check("GeoLite2-City") // provided by hand
	write("GeoIP2-City", "x")
	check("GeoLite2-City", "GeoLite2-City") // the paid one is no longer updated
	check("GeoIP2-City", "GeoLite2-City", "GeoIP2-City")
}

func TestWithCountryEdition(t *testing.T) {
	asn := []string{"GeoLite2-ASN"}
	if got := WithCountryEdition(asn); !slices.Equal(got, []string{"GeoLite2-ASN", "GeoLite2-Country"}) || len(asn) != 1 {
		t.Errorf("without a country edition: %v", got)
	}
	for _, have := range [][]string{{"GeoLite2-City", "GeoLite2-ASN"}, {"GeoIP2-Enterprise"}} {
		if got := WithCountryEdition(have); !slices.Equal(got, have) {
			t.Errorf("%v became %v", have, got)
		}
	}
}

func TestCountryRangeRecordBoundaries(t *testing.T) {
	for name, data := range map[string]string{
		"code with a path":              "../RO 192.0.2.0/24\n",
		"two countries for one network": "DE 192.0.2.0/24\nRO 192.0.2.0/25\n",
		"repeated country section":      "DE 192.0.2.0/25\nRO 198.51.100.0/24\nDE 203.0.113.0/24\n",
		"unmerged IPv4 siblings":        "RO 192.0.2.0/25\nRO 192.0.2.128/25\n",
		"unmerged IPv6 siblings":        "RO 2001:db8::/33\nRO 2001:db8:8000::/33\n",
	} {
		if got, err := ParseCountryRanges([]byte(data), []string{"../RO", "RO", "DE"}); err == nil {
			t.Errorf("%s: accepted %v", name, got)
		}
	}
}
