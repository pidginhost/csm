package firewall

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/geoip"
)

func TestLookupIPMatch(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "US.cidr"), []byte("203.0.113.0/24\n198.51.100.0/24\n"), 0600)
	_ = os.WriteFile(filepath.Join(dir, "DE.cidr"), []byte("192.0.2.0/24\n"), 0600)

	matches := LookupIP(dir, "203.0.113.5")
	if len(matches) != 1 || matches[0] != "US" {
		t.Errorf("got %v, want [US]", matches)
	}
}

func TestLookupIPNoMatch(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "US.cidr"), []byte("203.0.113.0/24\n"), 0600)

	matches := LookupIP(dir, "10.0.0.1")
	if len(matches) != 0 {
		t.Errorf("got %v, want empty", matches)
	}
}

func TestLookupIPInvalid(t *testing.T) {
	if got := LookupIP(t.TempDir(), "not-an-ip"); got != nil {
		t.Errorf("invalid IP should return nil, got %v", got)
	}
}

func TestLookupIPv6EmptyDir(t *testing.T) {
	if got := LookupIP(t.TempDir(), "2001:db8::1"); got != nil {
		t.Errorf("empty IPv6 country DB should return nil, got %v", got)
	}
}

func TestLookupIPEmptyDir(t *testing.T) {
	matches := LookupIP(t.TempDir(), "203.0.113.5")
	if len(matches) != 0 {
		t.Errorf("empty dir should return no matches, got %v", matches)
	}
}

func TestLookupIPMissingDir(t *testing.T) {
	matches := LookupIP(filepath.Join(t.TempDir(), "missing"), "203.0.113.5")
	if matches != nil {
		t.Errorf("missing dir should return nil, got %v", matches)
	}
}

func TestContainsIPSkipsComments(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.cidr")
	_ = os.WriteFile(path, []byte("# comment\n\n203.0.113.0/24\n"), 0600)

	ip := []byte{203, 0, 113, 5}
	if !containsIP(path, ip) {
		t.Error("should match after skipping comments")
	}
}

// countryDatabase stands in for the worker: it returns ranges for any file.
func countryDatabase(t *testing.T, ranges map[string][]string) (string, geoip.CountryReader) {
	t.Helper()
	db := filepath.Join(t.TempDir(), "GeoLite2-City.mmdb")
	if err := os.WriteFile(db, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return db, func(context.Context, *os.File, []string) (geoip.CountryRanges, error) {
		got := geoip.CountryRanges{Built: time.Unix(1_790_000_000, 0), Ranges: map[string][]netip.Prefix{}}
		for code, list := range ranges {
			for _, r := range list {
				got.Ranges[code] = append(got.Ranges[code], netip.MustParsePrefix(r))
			}
		}
		return got, nil
	}
}

func assertList(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if want == "" {
		if !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s exists: %q, %v", filepath.Base(path), got, err)
		}
		return
	}
	if err != nil || string(got) != want {
		t.Errorf("%s = %q, %v, want %q", filepath.Base(path), got, err, want)
	}
}

func TestUpdateCountryListsWritesBothFamilies(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "geoip")
	db, read := countryDatabase(t, map[string][]string{
		"RO": {"192.0.2.0/24", "198.51.100.0/24", "2001:db8:1::/48"},
		"DE": {"203.0.113.0/24"},
	})
	changed, built, err := UpdateCountryLists(t.Context(), dir, []string{"ro", "RO", "DE"}, db, read)
	if err != nil || len(changed) != 3 || built.Unix() != 1_790_000_000 {
		t.Fatalf("changed %v, built %s, err %v", changed, built, err)
	}
	assertList(t, filepath.Join(dir, "RO.cidr"), "192.0.2.0/24\n198.51.100.0/24\n")
	assertList(t, filepath.Join(dir, "RO.cidr6"), "2001:db8:1::/48\n")
	assertList(t, filepath.Join(dir, "DE.cidr"), "203.0.113.0/24\n")
	assertList(t, filepath.Join(dir, "DE.cidr6"), "")
	if got := LookupIP(dir, "2001:db8:1::5"); len(got) != 1 || got[0] != "RO" {
		t.Errorf("lookup = %v", got)
	}
	if changed, _, err = UpdateCountryLists(t.Context(), dir, []string{"RO", "DE"}, db, read); err != nil || len(changed) != 0 {
		t.Errorf("same database again: changed %v, err %v", changed, err)
	}
}

func TestUpdateCountryListsKeepsPreviousList(t *testing.T) {
	dir := t.TempDir()
	const before = "192.0.2.0/24\n198.51.100.0/24\n203.0.113.0/24\n"
	for name, body := range map[string]string{"RO.cidr": before, "RO.cidr6": "2001:db8::/32\n", "FR.cidr": before, "DE.cidr": before} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	db, read := countryDatabase(t, map[string][]string{
		"RO": {"192.0.2.0/24"},                    // a third of it, and no IPv6
		"DE": {"192.0.2.0/24", "198.51.100.0/24"}, // smaller, but plausible
	})
	changed, _, err := UpdateCountryLists(t.Context(), dir, []string{"RO", "FR", "DE"}, db, read)
	if err == nil {
		t.Fatal("implausible lists were not reported")
	}
	for _, want := range []string{"RO.cidr:", "RO.cidr6:", "FR:", "33%"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %s: %v", want, err)
		}
	}
	assertList(t, filepath.Join(dir, "RO.cidr"), before)
	assertList(t, filepath.Join(dir, "RO.cidr6"), "2001:db8::/32\n")
	assertList(t, filepath.Join(dir, "FR.cidr"), before)
	assertList(t, filepath.Join(dir, "DE.cidr"), "192.0.2.0/24\n198.51.100.0/24\n")
	if len(changed) != 1 {
		t.Errorf("changed %v, want only DE.cidr", changed)
	}
	// The way out the message names.
	if err := os.Remove(filepath.Join(dir, "RO.cidr")); err != nil {
		t.Fatal(err)
	}
	_, _, _ = UpdateCountryLists(t.Context(), dir, []string{"RO"}, db, read)
	assertList(t, filepath.Join(dir, "RO.cidr"), "192.0.2.0/24\n")
}

// No country has half of IPv4. That list would lock everybody out, and it must
// not hold back the other countries either.
func TestUpdateCountryListsRefusesImpossibleShare(t *testing.T) {
	dir := t.TempDir()
	db, read := countryDatabase(t, map[string][]string{
		"DE": {"16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/3", "128.0.0.0/3", "160.0.0.0/3", "2001:db8::/32"},
		"FR": {"198.51.100.0/24", "3000::/4"},
		"RO": {"192.0.2.0/24"},
		"US": {"16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/3"},
	})
	_, _, err := UpdateCountryLists(t.Context(), dir, []string{"DE", "FR", "RO", "US"}, db, read)
	if err == nil || !strings.Contains(err.Error(), "DE:") || !strings.Contains(err.Error(), "FR:") || strings.Contains(err.Error(), "US:") {
		t.Errorf("err = %v, want DE and FR named", err)
	}
	for _, name := range []string{"DE.cidr", "DE.cidr6", "FR.cidr", "FR.cidr6"} {
		assertList(t, filepath.Join(dir, name), "")
	}
	assertList(t, filepath.Join(dir, "RO.cidr"), "192.0.2.0/24\n")
	assertList(t, filepath.Join(dir, "US.cidr"), "16.0.0.0/4\n32.0.0.0/3\n64.0.0.0/3\n")
}

func TestUpdateCountryListsFailures(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "RO.cidr"), []byte("192.0.2.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	db, read := countryDatabase(t, map[string][]string{"RO": {"198.51.100.0/24"}, "DE": {"203.0.113.0/24"}})
	broken := func(context.Context, *os.File, []string) (geoip.CountryRanges, error) {
		return geoip.CountryRanges{}, errors.New("no worker")
	}
	if _, _, err := UpdateCountryLists(t.Context(), dir, []string{"RO"}, db, broken); err == nil || !strings.Contains(err.Error(), "no worker") {
		t.Errorf("unreadable database: %v", err)
	}
	if _, _, err := UpdateCountryLists(t.Context(), dir, []string{"RO"}, db+"x", read); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing database: %v", err)
	}
	assertList(t, filepath.Join(dir, "RO.cidr"), "192.0.2.0/24\n")
	// One list that cannot be written does not hold back the others.
	if err := os.Mkdir(filepath.Join(dir, "DE.cidr"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := UpdateCountryLists(t.Context(), dir, []string{"DE", "RO"}, db, read); err == nil || !strings.Contains(err.Error(), "DE.cidr") {
		t.Errorf("unwritable list: %v", err)
	}
	assertList(t, filepath.Join(dir, "RO.cidr"), "198.51.100.0/24\n")
}

func TestCountryListsRejectUnsafeCode(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "geoip")
	db, read := countryDatabase(t, map[string][]string{
		"../RO": {"192.0.2.0/24"},
		"DE":    {"198.51.100.0/24"},
	})
	changed, _, err := UpdateCountryLists(t.Context(), dir, []string{"../RO", "DE"}, db, read)
	if err == nil || len(changed) != 1 {
		t.Errorf("changed %v, error %v", changed, err)
	}
	assertList(t, filepath.Join(root, "RO.cidr"), "")
	assertList(t, filepath.Join(dir, "DE.cidr"), "198.51.100.0/24\n")
}

func TestCountryListsCountDistinctAddressesExactly(t *testing.T) {
	dir := t.TempDir()
	const old6 = "2001:db8::/33\n2001:db8:8000::/128\n"
	const old4 = "192.0.2.0/24\n192.0.2.0/25\n192.0.2.0/24\n"
	for file, body := range map[string]string{"RO.cidr6": old6, "DE.cidr": old4} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	db, read := countryDatabase(t, map[string][]string{
		"RO": {"2001:db8::/34"},
		"DE": {"198.51.100.0/25"},
	})
	changed, _, err := UpdateCountryLists(t.Context(), dir, []string{"RO", "DE"}, db, read)
	if err == nil || !strings.Contains(err.Error(), "RO.cidr6") || len(changed) != 1 {
		t.Errorf("changed %v, error %v", changed, err)
	}
	assertList(t, filepath.Join(dir, "RO.cidr6"), old6)
	assertList(t, filepath.Join(dir, "DE.cidr"), "198.51.100.0/25\n")

	limit := netip.MustParsePrefix("2001:db8::/7").Masked()
	extra := netip.PrefixFrom(limit.Addr().Prev(), 128)
	if !plausibleShare([]netip.Prefix{limit}) || plausibleShare([]netip.Prefix{extra, limit}) {
		t.Fatal("IPv6 share limit is not exact")
	}
}

func TestCountryListsKeepLegacyPrefixLengths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "RO.cidr")
	const old = "192.0.2.0/024\n"
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	db, read := countryDatabase(t, map[string][]string{"RO": {"192.0.2.0/26"}})
	if changed, _, err := UpdateCountryLists(t.Context(), dir, []string{"RO"}, db, read); err == nil || len(changed) != 0 {
		t.Errorf("accepted a quarter of the installed list: %v, %v", changed, err)
	}
	assertList(t, path, old)
}

func TestCountryListsDiscardReplacedDatabase(t *testing.T) {
	dir := t.TempDir()
	db, read := countryDatabase(t, map[string][]string{"RO": {"192.0.2.0/24"}})
	list := filepath.Join(dir, "RO.cidr")
	const newer = "198.51.100.0/24\n"
	replace := func(ctx context.Context, file *os.File, codes []string) (geoip.CountryRanges, error) {
		if err := os.WriteFile(db+".tmp", []byte("y"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(db+".tmp", db); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(list, []byte(newer), 0o600); err != nil {
			t.Fatal(err)
		}
		return read(ctx, file, codes)
	}
	changed, built, err := UpdateCountryLists(t.Context(), dir, []string{"RO"}, db, replace)
	if err == nil || !built.IsZero() || len(changed) != 0 {
		t.Errorf("stale worker reply: changed %v, built %v, error %v", changed, built, err)
	}
	assertList(t, list, newer)
}

func TestCountryListsConcurrentPublication(t *testing.T) {
	dir := t.TempDir()
	db, read := countryDatabase(t, map[string][]string{"RO": {"192.0.2.0/24"}})
	other, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err = syscall.Flock(int(other.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	changed, built, err := UpdateCountryLists(t.Context(), dir, []string{"RO"}, db, read)
	if !errors.Is(err, syscall.EWOULDBLOCK) || !built.IsZero() || len(changed) != 0 {
		t.Fatalf("concurrent update: changed %v, built %v, error %v", changed, built, err)
	}
	assertList(t, filepath.Join(dir, "RO.cidr"), "")
}
