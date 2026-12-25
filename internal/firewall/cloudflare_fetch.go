package firewall

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/pidginhost/csm/internal/atomicio"
)

const (
	cfIPv4URL = "https://www.cloudflare.com/ips-v4"
	cfIPv6URL = "https://www.cloudflare.com/ips-v6"

	// CloudflareCoverageWarning is shared by every operator-facing block
	// response so API, CLI, and finding wording cannot drift apart.
	CloudflareCoverageWarning = "IP is inside a Cloudflare allow range; ports 80/443 from it are still accepted"
)

// FetchCloudflareIPs downloads the current Cloudflare IP ranges, honouring
// ctx. A caller shutting down cancels it rather than waiting out the HTTP
// timeout: on a host that cannot reach cloudflare.com -- an egress-restricted
// server among them -- that wait is the full timeout, twice.
func FetchCloudflareIPs(ctx context.Context) (ipv4, ipv6 []string, err error) {
	client := &http.Client{Timeout: 30 * time.Second}
	return fetchCloudflareIPs(ctx, client)
}

func fetchCloudflareIPs(ctx context.Context, client *http.Client) (ipv4, ipv6 []string, err error) {
	ipv4, ipv4Err := fetchCIDRList(ctx, client, cfIPv4URL)
	if ipv4Err != nil {
		ipv4Err = fmt.Errorf("fetching CF IPv4: %w", ipv4Err)
	}
	if ctx.Err() != nil {
		// Cancelled between the two fetches: do not start the second.
		return ipv4, nil, errors.Join(ipv4Err, ctx.Err())
	}
	ipv6, ipv6Err := fetchCIDRList(ctx, client, cfIPv6URL)
	if ipv6Err != nil {
		ipv6Err = fmt.Errorf("fetching CF IPv6: %w", ipv6Err)
	}
	return ipv4, ipv6, errors.Join(ipv4Err, ipv6Err)
}

// fetchCIDRList fetches a URL and parses one CIDR per line.
// The published lists hold a few dozen ranges.
const maxCloudflareListBytes = 1 << 20

func fetchCIDRList(ctx context.Context, client *http.Client, url string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}

	limited := &io.LimitedReader{R: resp.Body, N: maxCloudflareListBytes + 1}
	scanner := bufio.NewScanner(limited)
	cidrs := parseCloudflareResponse(scanner)
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("reading %s: %w", url, err)
	}
	if limited.N <= 0 {
		return nil, fmt.Errorf("list from %s is larger than %d bytes", url, maxCloudflareListBytes)
	}
	// A 200 with no ranges is an interstitial, a proxy page or a truncated
	// body, never an empty Cloudflare list. Publishing it would flush every
	// Cloudflare guard, so the previous list must stay in force.
	if len(cidrs) == 0 {
		return nil, fmt.Errorf("no CIDR ranges in response from %s", url)
	}
	for _, cidr := range cidrs {
		if cloudflareRangeTooWide(cidr) {
			return nil, fmt.Errorf("list from %s holds the range %s, which is too wide to be Cloudflare's", url, cidr)
		}
	}
	return cidrs, nil
}

// cloudflareRangeTooWide allows some growth over the widest ranges Cloudflare
// has published, a /12 and a /29. A listed range reaches the web ports past the
// block list, so a wider one would open them to everybody in it.
func cloudflareRangeTooWide(cidr string) bool {
	ip, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return true
	}
	ones, bits := network.Mask.Size()
	if bits == 32 {
		return ones < 10
	}
	// Masking a prefix shorter than /96 can erase the mapped IPv4 marker.
	return ones < 24 || ip.To4() != nil
}

// parseCloudflareResponse parses lines from a scanner, returning valid CIDRs.
// Skips blank lines, comments, and invalid entries.
func parseCloudflareResponse(scanner *bufio.Scanner) []string {
	var cidrs []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		_, _, err := net.ParseCIDR(line)
		if err != nil {
			continue
		}
		cidrs = append(cidrs, line)
	}
	return cidrs
}

// SaveCFState persists the Cloudflare CIDRs for status and coverage checks.
func SaveCFState(statePath string, ipv4, ipv6 []string, refreshed time.Time) error {
	path := statePath
	if !strings.HasSuffix(path, "/firewall") {
		path += "/firewall"
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		return fmt.Errorf("creating Cloudflare state directory: %w", err)
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "# refreshed: %s\n", refreshed.Format(time.RFC3339))
	sb.WriteString("# ipv4\n")
	for _, cidr := range ipv4 {
		sb.WriteString(cidr)
		sb.WriteByte('\n')
	}
	sb.WriteString("# ipv6\n")
	for _, cidr := range ipv6 {
		sb.WriteString(cidr)
		sb.WriteByte('\n')
	}

	file := path + "/cf_whitelist.txt"
	if err := atomicio.AtomicWrite(file, 0600, []byte(sb.String())); err != nil {
		return fmt.Errorf("writing Cloudflare state: %w", err)
	}
	return nil
}

// CloudflareRangesCover reports whether ip falls inside any of the given
// Cloudflare CIDR ranges. The input chain accepts Cloudflare edges on TCP
// 80/443 before the blocked-IP drop, so blocking a covered IP does not stop
// its web traffic; callers use this to warn the operator at block time.
// Malformed CIDRs are skipped so one bad cache line cannot hide coverage.
func CloudflareRangesCover(v4, v6 []string, ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	ranges := v4
	if parsed.To4() == nil {
		ranges = v6
	}
	for _, cidr := range ranges {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if network.Contains(parsed) {
			return true
		}
	}
	return false
}

// LoadCFState reads the cached Cloudflare CIDRs.
func LoadCFState(statePath string) (ipv4, ipv6 []string) {
	path := statePath
	if !strings.HasSuffix(path, "/firewall") {
		path += "/firewall"
	}
	file := path + "/cf_whitelist.txt"

	// #nosec G304 -- fixed filename under operator-configured statePath.
	f, err := os.Open(file)
	if err != nil {
		return nil, nil
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	section := "ipv4"
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "# ipv4" {
			section = "ipv4"
			continue
		}
		if line == "# ipv6" {
			section = "ipv6"
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch section {
		case "ipv4":
			ipv4 = append(ipv4, line)
		case "ipv6":
			ipv6 = append(ipv6, line)
		}
	}
	return ipv4, ipv6
}

// LoadCFRefreshTime reads the last CF refresh time from state.
func LoadCFRefreshTime(statePath string) time.Time {
	path := statePath
	if !strings.HasSuffix(path, "/firewall") {
		path += "/firewall"
	}
	file := path + "/cf_whitelist.txt"

	// #nosec G304 -- fixed filename under operator-configured statePath.
	f, err := os.Open(file)
	if err != nil {
		return time.Time{}
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	if scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "# refreshed: ") {
			ts := strings.TrimPrefix(line, "# refreshed: ")
			if t, err := time.Parse(time.RFC3339, ts); err == nil {
				return t
			}
		}
	}
	return time.Time{}
}
