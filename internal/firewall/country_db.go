package firewall

import (
	"bytes"
	"fmt"
	"io"
	"iter"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"

	"github.com/pidginhost/csm/internal/geoip"
)

// CountryDBDir returns the directory holding the per-country CIDR files:
// country_db_path when set, otherwise the geoip directory under the state
// path, which is where `csm firewall update-geoip` writes. Every consumer
// (engine, CLI update and lookup) resolves through here so an empty setting
// cannot leave country blocking armed on one surface and inert on another.
func CountryDBDir(cfg *FirewallConfig, statePath string) string {
	if cfg != nil && cfg.CountryDBPath != "" {
		return cfg.CountryDBPath
	}
	return filepath.Join(statePath, "geoip")
}

// countryBlockingActive reports whether the operator asked for country
// blocking. The DB directory always resolves, so the code list alone decides.
func countryBlockingActive(cfg *FirewallConfig) bool {
	return cfg != nil && len(cfg.CountryBlock) > 0
}

// MissingCountryLists names the blocked countries without a usable IPv4 list
// in dir. Not every country has IPv6 ranges, so those are not counted.
func MissingCountryLists(cfg *FirewallConfig, dir string) []string {
	if cfg == nil {
		return nil
	}
	var missing []string
	for _, code := range cfg.CountryBlock {
		cc, ok := geoip.CountryCode(code)
		if !ok {
			continue // Config validation reports malformed codes separately.
		}
		data, _ := readCountryList(filepath.Join(dir, cc+".cidr"))
		usable := false
		for range countryPrefixes(data, false) {
			usable = true
			break
		}
		if !usable {
			missing = append(missing, code)
		}
	}
	return missing
}

// Validation runs before the firewall starts. A pipe must not hold up
// startup, and a device must not be read as an unbounded list.
func openCountryList(path string) (*os.File, error) {
	// #nosec G304 -- operator's list directory. Check the opened file below.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular country list", path)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func readCountryList(path string) ([]byte, error) {
	f, err := openCountryList(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// Keep the file syntax the engine has always accepted, including prefix
// lengths with leading zeros and mapped IPv4 addresses in IPv4 lists.
func countryPrefixes(data []byte, ipv6 bool) iter.Seq[netip.Prefix] {
	return func(yield func(netip.Prefix) bool) {
		for line := range bytes.Lines(data) {
			_, network, err := net.ParseCIDR(string(bytes.TrimSpace(line)))
			if err != nil {
				continue
			}
			addr, _ := netip.AddrFromSlice(network.IP)
			ones, bits := network.Mask.Size()
			addr = addr.Unmap()
			if addr.Is6() == ipv6 && !yield(netip.PrefixFrom(addr, addr.BitLen()-(bits-ones))) {
				return
			}
		}
	}
}
