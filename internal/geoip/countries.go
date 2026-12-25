package geoip

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// MaxCountryRangesBytes bounds the ranges of all requested countries.
const MaxCountryRangesBytes = 64 << 20

// countryEditions carry a country for each network, the more accurate first.
var countryEditions = []string{"GeoIP2-Country", "GeoIP2-City", "GeoIP2-Enterprise", "GeoLite2-Country", "GeoLite2-City"}

// WithCountryEdition returns the editions to download so that one of them
// tells the country of an address.
func WithCountryEdition(editions []string) []string {
	if slices.ContainsFunc(editions, func(e string) bool { return slices.Contains(countryEditions, e) }) {
		return editions
	}
	return append(slices.Clone(editions), "GeoLite2-Country")
}

// CountryDatabase returns the database in dbDir to read country ranges from,
// or "" when there is none. A database of a configured edition comes first:
// one that is no longer configured is no longer updated.
func CountryDatabase(dbDir string, editions []string) string {
	for _, configured := range []bool{true, false} {
		for _, edition := range countryEditions {
			if slices.Contains(editions, edition) != configured {
				continue
			}
			path := filepath.Join(dbDir, edition+".mmdb")
			if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Size() > 0 {
				return path
			}
		}
	}
	return ""
}

// CountryRanges is what a database says about the requested countries.
type CountryRanges struct {
	Built  time.Time
	Ranges map[string][]netip.Prefix // by upper-case code: IPv4 before IPv6, ascending, disjoint

	source string
	info   os.FileInfo
}

// CheckSource detects a database replaced during the worker pass or while
// the daemon waited for a firewall restart. Only the parent sets its identity.
func (r CountryRanges) CheckSource() error {
	current, err := os.Stat(r.source)
	if err != nil {
		return err
	}
	if !os.SameFile(r.info, current) || r.info.Size() != current.Size() || !r.info.ModTime().Equal(current.ModTime()) {
		return fmt.Errorf("%s changed while building country lists, retry the update", r.source)
	}
	return nil
}

// CountryReader reads the ranges of codes from an open database.
type CountryReader func(ctx context.Context, db *os.File, codes []string) (CountryRanges, error)

// ReadCountryDatabase hands an open database to the country worker.
func ReadCountryDatabase(ctx context.Context, dbFile string, codes []string, read CountryReader) (CountryRanges, error) {
	db, err := os.OpenFile(dbFile, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- CSM's own database folder.
	if err != nil {
		return CountryRanges{}, err
	}
	defer func() { _ = db.Close() }()
	info, err := db.Stat()
	if err != nil {
		return CountryRanges{}, err
	}
	if !info.Mode().IsRegular() {
		return CountryRanges{}, fmt.Errorf("%s is not a regular country database", dbFile)
	}
	got, err := read(ctx, db, codes)
	if err != nil {
		return CountryRanges{}, fmt.Errorf("reading %s: %w", dbFile, err)
	}
	got.source, got.info = dbFile, info
	return got, nil
}

var (
	publicIPv6   = netip.MustParsePrefix("2000::/3")
	reservedIPv4 = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("224.0.0.0/3"),
	}
)

// isPublic reports whether p can belong to a country. Some databases name one
// for reserved space too, and blocking that would cut off local networks.
func isPublic(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return !slices.ContainsFunc(reservedIPv4, p.Overlaps)
	}
	return p.Bits() >= publicIPv6.Bits() && publicIPv6.Contains(p.Addr())
}

// CountryCode returns a safe two-letter identifier for records and file
// names. Config validation handles whether the country exists.
func CountryCode(code string) (string, bool) {
	if len(code) != 2 {
		return "", false
	}
	code = strings.ToUpper(code)
	return code, len(code) == 2 && code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z'
}

// WriteCountryRanges writes the ranges of codes in the database db, one
// "CC range" line each. It returns when the database was built.
func WriteCountryRanges(w io.Writer, db []byte, codes []string) (time.Time, error) {
	r, err := maxminddb.OpenBytes(db)
	if err != nil {
		return time.Time{}, err
	}
	wanted := make(map[string][]netip.Prefix, len(codes))
	for _, code := range codes {
		if cc, ok := CountryCode(code); ok {
			wanted[cc] = nil
		}
	}
	countries := map[uintptr]string{} // Networks share their records.
	for res := range r.Networks() {
		if err := res.Err(); err != nil {
			return time.Time{}, err
		}
		code, known := countries[res.Offset()]
		if !known {
			if err := res.DecodePath(&code, "country", "iso_code"); err != nil {
				return time.Time{}, err
			}
			countries[res.Offset()] = code
		}
		if ranges, ok := wanted[code]; ok && isPublic(res.Prefix()) {
			wanted[code] = appendRange(ranges, res.Prefix())
		}
	}
	out := bufio.NewWriter(w)
	for _, code := range slices.Sorted(maps.Keys(wanted)) {
		for _, p := range wanted[code] {
			if _, err := fmt.Fprintf(out, "%s %s\n", code, p); err != nil {
				return time.Time{}, err
			}
		}
	}
	return time.Unix(int64(r.Metadata.BuildEpoch), 0).UTC(), out.Flush() // #nosec G115 -- the date is only shown.
}

// appendRange adds p, which follows every range before it, and joins ranges
// that together are one larger range.
func appendRange(ranges []netip.Prefix, p netip.Prefix) []netip.Prefix {
	for len(ranges) > 0 && p.Bits() > 0 {
		last := ranges[len(ranges)-1]
		if !rangeSiblings(last, p) {
			break
		}
		ranges, p = ranges[:len(ranges)-1], netip.PrefixFrom(p.Addr(), p.Bits()-1).Masked()
	}
	return append(ranges, p)
}

// For disjoint prefixes in address order, only siblings share a parent.
func rangeSiblings(a, b netip.Prefix) bool {
	return a.Bits() == b.Bits() && netip.PrefixFrom(b.Addr(), b.Bits()-1).Contains(a.Addr())
}

// ParseCountryRanges checks and reads what WriteCountryRanges wrote. It
// accepts nothing else: the text comes from a process that read a database
// from the network.
func ParseCountryRanges(data []byte, codes []string) (map[string][]netip.Prefix, error) {
	wanted := make(map[string]bool, len(codes))
	for _, code := range codes {
		if cc, ok := CountryCode(code); ok {
			wanted[cc] = true
		}
	}
	ranges := map[string][]netip.Prefix{}
	var previous string
	count := 0
	for raw := range bytes.Lines(data) {
		if len(raw) > len("CC ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128\n") {
			return nil, errors.New("oversized country range")
		}
		line, whole := strings.CutSuffix(string(raw), "\n")
		code, text, ok := strings.Cut(line, " ")
		if !whole || !ok || !wanted[code] || code < previous {
			return nil, errors.New("invalid country range record")
		}
		p, err := netip.ParsePrefix(text)
		if err != nil || p.String() != text || p != p.Masked() || p.Addr().Is4In6() || !isPublic(p) {
			return nil, errors.New("invalid country range")
		}
		if have := ranges[code]; len(have) > 0 {
			last := have[len(have)-1]
			if last.Overlaps(p) || !last.Addr().Less(p.Addr()) {
				return nil, errors.New("country ranges out of order")
			}
			if rangeSiblings(last, p) {
				return nil, errors.New("unmerged country ranges")
			}
		}
		ranges[code] = append(ranges[code], p)
		previous = code
		count++
	}
	// A database network can have only one country. Sorting a copy keeps
	// each country's IPv4 and IPv6 records in their original order.
	if len(ranges) > 1 {
		all := make([]netip.Prefix, 0, count)
		for _, list := range ranges {
			all = append(all, list...)
		}
		slices.SortFunc(all, netip.Prefix.Compare)
		for i := 1; i < len(all); i++ {
			if all[i-1].Overlaps(all[i]) {
				return nil, errors.New("overlapping country ranges")
			}
		}
	}
	return ranges, nil
}
