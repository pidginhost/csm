//go:build linux

package firewall

import (
	"fmt"
	"net"
	"os"

	"github.com/google/nftables"
)

// SetCloudflareRanges stores the ranges the next Apply installs. The daemon
// calls this with the cached list before the first Apply.
func (e *Engine) SetCloudflareRanges(ipv4, ipv6 []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cloudflare4, e.cloudflare6 = ipv4, ipv6
}

// UpdateCloudflareSet flushes and repopulates the Cloudflare nftables sets.
func (e *Engine) UpdateCloudflareSet(ipv4, ipv6 []string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.lifecycleReadyLocked(); err != nil {
		return err
	}

	// Require both sets -- FlushSet/SetAddElements panic on a nil set, and
	// neither exists before createSets has run.
	if e.setCFWhitelist == nil || e.setCFWhitelist6 == nil {
		return fmt.Errorf("cf_whitelist sets not initialized")
	}

	// Flush existing entries
	e.conn.FlushSet(e.setCFWhitelist)
	e.conn.FlushSet(e.setCFWhitelist6)

	if err := e.fillCloudflareSets(ipv4, ipv6); err != nil {
		return err
	}

	if err := e.conn.Flush(); err != nil {
		return fmt.Errorf("flushing CF whitelist: %w", err)
	}

	e.cloudflare4, e.cloudflare6 = ipv4, ipv6
	fmt.Fprintf(os.Stderr, "firewall: cloudflare whitelist updated: %d IPv4, %d IPv6 CIDRs\n",
		len(ipv4), len(ipv6))
	return nil
}

// fillCloudflareSets queues the ranges for both sets on e.conn.
func (e *Engine) fillCloudflareSets(ipv4, ipv6 []string) error {
	var elems4, elems6 []nftables.SetElement
	for _, cidr := range ipv4 {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		start := network.IP.To4()
		end := lastIPInRange(network)
		if start == nil || end == nil {
			continue
		}
		elems4 = appendIntervalSetElements(elems4, start, end)
	}
	for _, cidr := range ipv6 {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if network.IP.To4() != nil {
			continue
		}
		start := network.IP.To16()
		end := lastIPInRange(network)
		if start == nil || end == nil {
			continue
		}
		elems6 = appendIntervalSetElements(elems6, start, end)
	}
	if len(elems4) > 0 {
		if err := e.conn.SetAddElements(e.setCFWhitelist, NormalizeIntervalElements(elems4)); err != nil {
			return fmt.Errorf("adding CF IPv4 elements: %w", err)
		}
	}
	if len(elems6) > 0 {
		if err := e.conn.SetAddElements(e.setCFWhitelist6, NormalizeIntervalElements(elems6)); err != nil {
			return fmt.Errorf("adding CF IPv6 elements: %w", err)
		}
	}
	return nil
}

// CloudflareIPs returns the currently configured Cloudflare CIDRs from the cached state.
func (e *Engine) CloudflareIPs() (ipv4, ipv6 []string) {
	return LoadCFState(e.statePath)
}

// CloudflareCovers reports whether ip is inside an installed Cloudflare range,
// meaning a block of it leaves TCP 80/443 reachable (the CF accept precedes
// the blocked drop in the input chain). The saved list is no guide: it stays
// behind when Cloudflare support is turned off.
func (e *Engine) CloudflareCovers(ip string) bool {
	e.mu.Lock()
	v4, v6 := e.cloudflare4, e.cloudflare6
	e.mu.Unlock()
	return CloudflareRangesCover(v4, v6, ip)
}
