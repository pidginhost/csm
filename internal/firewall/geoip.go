package firewall

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/geoip"
)

// maxListLine bounds a line of a list. Operators can supply their own lists.
const maxListLine = 16 << 20

// UpdateCountryLists writes the address lists of the given countries from the
// GeoLite2 database at dbFile: {dir}/{CC}.cidr for IPv4 and {dir}/{CC}.cidr6
// for IPv6. It returns the files it changed and when the database was built.
// A list that cannot be right leaves the previous file in place and is part of
// the error; the other lists are still written.
func UpdateCountryLists(ctx context.Context, dir string, codes []string, dbFile string, read geoip.CountryReader) (changed []string, built time.Time, err error) {
	got, err := geoip.ReadCountryDatabase(ctx, dbFile, codes, read)
	if err != nil {
		return nil, time.Time{}, err
	}
	return WriteCountryLists(dir, codes, got)
}

// WriteCountryLists publishes the result of ReadCountryDatabase. The daemon checks
// ownership of the destination again after the worker finishes.
func WriteCountryLists(dir string, codes []string, got geoip.CountryRanges) (changed []string, built time.Time, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, time.Time{}, fmt.Errorf("creating the country list folder: %w", err)
	}
	// A manual update can race the daemon. Serialize the source check,
	// comparison with previous lists and publication across both processes.
	folder, err := os.Open(dir) // #nosec G304 -- operator-configured country list directory.
	if err != nil {
		return nil, time.Time{}, err
	}
	defer folder.Close()
	// #nosec G115 -- an open file descriptor fits in int.
	if err := syscall.Flock(int(folder.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, time.Time{}, fmt.Errorf("locking country lists for update: %w", err)
	}
	if err := got.CheckSource(); err != nil {
		return nil, time.Time{}, err
	}
	var problems []error
	done := map[string]bool{}
	for _, raw := range codes {
		code, ok := geoip.CountryCode(raw)
		if !ok {
			problems = append(problems, fmt.Errorf("invalid country code %q", raw))
			continue
		}
		if done[code] {
			continue
		}
		done[code] = true
		ranges := got.Ranges[code]
		if len(ranges) == 0 {
			problems = append(problems, fmt.Errorf("%s: the database has no addresses for this country code", code))
			continue
		}
		if !plausibleShare(ranges) {
			problems = append(problems, fmt.Errorf("%s: the database gives this country more addresses than any country has; its previous list, if any, stays in use", code))
			continue
		}
		v6 := slices.IndexFunc(ranges, func(p netip.Prefix) bool { return p.Addr().Is6() })
		if v6 < 0 {
			v6 = len(ranges)
		}
		for _, list := range []struct {
			name   string
			ranges []netip.Prefix
		}{{code + ".cidr", ranges[:v6]}, {code + ".cidr6", ranges[v6:]}} {
			path := filepath.Join(dir, list.name)
			wrote, err := writeCountryList(path, list.ranges)
			if err != nil {
				problems = append(problems, fmt.Errorf("%s: %w", list.name, err))
			} else if wrote {
				changed = append(changed, path)
			}
		}
	}
	return changed, got.Built, errors.Join(problems...)
}

// writeCountryList replaces the list at path, and reports whether it changed.
func writeCountryList(path string, ranges []netip.Prefix) (bool, error) {
	old, err := readCountryList(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	// Operator lists can overlap or repeat a range. Sort the broader
	// prefix first at each address and count each address only once.
	previous := slices.Collect(countryPrefixes(old, strings.HasSuffix(path, ".cidr6")))
	slices.SortFunc(previous, netip.Prefix.Compare)
	var before, now, size big.Int
	var last netip.Prefix
	for _, p := range previous {
		if !last.Overlaps(p) {
			addAddresses(&before, &size, p)
			last = p
		}
	}
	var data bytes.Buffer
	for _, p := range ranges {
		addAddresses(&now, &size, p)
		data.WriteString(p.String())
		data.WriteByte('\n')
	}
	// A country does not lose half of its addresses between two updates. A
	// damaged database would otherwise lift most of a block without a word.
	if new(big.Int).Lsh(&now, 1).Cmp(&before) < 0 {
		percent, _ := new(big.Rat).SetFrac(&now, &before).Float64()
		return false, fmt.Errorf("the new list covers %.0f%% of the addresses in the previous one, which stays in use; delete %s and run csm firewall update-geoip to accept the new list", 100*percent, path)
	}
	if bytes.Equal(old, data.Bytes()) {
		return false, nil
	}
	return true, atomicio.AtomicWrite(path, 0o600, data.Bytes())
}

// plausibleShare refuses more than half of IPv4 or a sixteenth of public IPv6
// for one country. Such a list would lock everybody out.
func plausibleShare(ranges []netip.Prefix) bool {
	var v4, v6, size big.Int
	for _, p := range ranges {
		if p.Addr().Is4() {
			addAddresses(&v4, &size, p)
		} else {
			addAddresses(&v6, &size, p)
		}
	}
	return v4.Cmp(big.NewInt(1<<31)) <= 0 && v6.Cmp(new(big.Int).Lsh(big.NewInt(1), 128-3-4)) <= 0
}

// Small IPv6 ranges must still count alongside a large allocation.
func addAddresses(total, size *big.Int, p netip.Prefix) {
	size.Lsh(size.SetInt64(1), uint(p.Addr().BitLen()-p.Bits()))
	total.Add(total, size)
}

// LookupIP finds which country CIDR files contain the given IP.
// Returns matching country codes.
func LookupIP(dbPath string, ip string) []string {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return nil
	}

	// IPv4 (incl. v4-mapped) matches against .cidr files; IPv6 against .cidr6.
	var suffix string
	var needle net.IP
	if ip4 := parsed.To4(); ip4 != nil {
		suffix = ".cidr"
		needle = ip4
	} else {
		suffix = ".cidr6"
		needle = parsed.To16()
	}
	if needle == nil {
		return nil
	}

	entries, err := os.ReadDir(dbPath)
	if err != nil {
		return nil
	}

	var matches []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), suffix) {
			continue
		}
		code := strings.TrimSuffix(entry.Name(), suffix)
		if containsIP(filepath.Join(dbPath, entry.Name()), needle) {
			matches = append(matches, code)
		}
	}
	return matches
}

func containsIP(cidrFile string, ip net.IP) bool {
	f, err := openCountryList(cidrFile)
	if err != nil {
		return false
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(nil, maxListLine+1)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		_, network, err := net.ParseCIDR(line)
		if err != nil {
			continue
		}
		if network.Contains(ip) {
			return true
		}
	}
	return false
}
