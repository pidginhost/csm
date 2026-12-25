package firewall

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/remotedata"
)

const (
	geoIPBaseURL   = "https://raw.githubusercontent.com/herrbischoff/country-ip-blocks/master/ipv4/"
	geoIPBaseURLv6 = "https://raw.githubusercontent.com/herrbischoff/country-ip-blocks/master/ipv6/"
)

// UpdateGeoIPDB downloads country CIDR lists from a public source.
// Creates one file per country code per family: {dbPath}/{CC}.cidr (IPv4)
// and {dbPath}/{CC}.cidr6 (IPv6). IPv6 is best-effort so a country with no v6
// allocation does not fail the update. The return value is the number of CIDR
// files refreshed.
func UpdateGeoIPDB(dbPath string, countryCodes []string) (int, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	return updateGeoIPDBWithClient(dbPath, countryCodes, client)
}

func updateGeoIPDBWithClient(dbPath string, countryCodes []string, client *http.Client) (int, error) {
	if err := os.MkdirAll(dbPath, 0700); err != nil {
		return 0, fmt.Errorf("creating geoip directory: %w", err)
	}

	updated := 0
	attempted := false

	for _, code := range countryCodes {
		code = strings.ToLower(strings.TrimSpace(code))
		if len(code) != 2 {
			continue
		}

		attempted = true
		cc := strings.ToUpper(code)
		if downloadCIDRFile(client, geoIPBaseURL+code+".cidr", filepath.Join(dbPath, cc+".cidr")) {
			updated++
		}
		if downloadCIDRFile(client, geoIPBaseURLv6+code+".cidr", filepath.Join(dbPath, cc+".cidr6")) {
			updated++
		}
	}

	if attempted && updated == 0 {
		return 0, fmt.Errorf("geoip: no country lists updated")
	}
	return updated, nil
}

// downloadCIDRFile fetches url into outPath atomically. Returns false (and
// logs) on any HTTP, write, or invalid-payload condition so the caller can
// treat each family independently.
func downloadCIDRFile(client *http.Client, url, outPath string) bool {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "geoip: error downloading %s: %v\n", url, err)
		return false
	}
	resp, err := remotedata.Do(client, req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "geoip: error downloading %s: %v\n", url, err)
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		fmt.Fprintf(os.Stderr, "geoip: %s returned HTTP %d\n", url, resp.StatusCode)
		return false
	}
	ranges, err := remotedata.CountryRanges(context.Background(), resp.Body)
	if err != nil {
		fmt.Fprintf(os.Stderr, "geoip: error reading %s, keeping previous file: %v\n", url, err)
		return false
	}
	// A 200 with no parseable CIDR (an HTML interstitial, a moved path) must
	// not replace the last good file, or the next restart builds an empty
	// country set while the update reported success.
	if len(ranges) == 0 {
		fmt.Fprintf(os.Stderr, "geoip: %s holds no CIDR entries, keeping previous file\n", url)
		return false
	}
	ipv6 := strings.HasSuffix(outPath, ".cidr6")
	var data bytes.Buffer
	for _, r := range ranges {
		if r.Addr().Is4In6() || r.Addr().Is6() != ipv6 {
			fmt.Fprintf(os.Stderr, "geoip: wrong address family in %s, keeping previous file\n", url)
			return false
		}
		data.WriteString(r.String())
		data.WriteByte('\n')
	}
	if err := atomicio.AtomicWrite(outPath, 0o600, data.Bytes()); err != nil {
		fmt.Fprintf(os.Stderr, "geoip: error installing %s: %v\n", outPath, err)
		return false
	}
	fmt.Fprintf(os.Stderr, "geoip: updated %s (%d ranges)\n", outPath, len(ranges))
	return true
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
	// #nosec G304 -- cidrFile is filepath.Join under operator-configured dbPath.
	f, err := os.Open(cidrFile)
	if err != nil {
		return false
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	// The download limits the file, not a line.
	scanner.Buffer(nil, int(remotedata.MaxBody(remotedata.KindCountry))+1)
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
