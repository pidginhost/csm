// scrub-evidence writes copies of release evidence files into a directory with
// every public IP address replaced. The cPanel release test runs on a
// long-lived internet-facing host, so its journal and logs record third-party
// addresses; documentation, private, loopback and other non-global addresses
// stay readable. Raw files stay outside the retained artifacts, so an
// interrupted job never uploads an unscrubbed copy.
package main

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
)

const placeholder = "<public-ip>"

var (
	// The dashed form is how reverse-DNS style host names embed an address.
	ipv4Pattern = `\b\d{1,3}(?:\.\d{1,3}){3}\b|\b\d{1,3}(?:-\d{1,3}){3}\b`
	ipv4Only    = regexp.MustCompile(ipv4Pattern)
	addresses   = regexp.MustCompile(`(?:[0-9A-Fa-f]{0,4}:){2,7}(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]{1,4})?|` + ipv4Pattern)

	keep = []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("100.64.0.0/10"),
	}
)

func public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range keep {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

func scrub(b []byte) []byte {
	return addresses.ReplaceAllFunc(b, func(m []byte) []byte {
		a, err := netip.ParseAddr(string(bytes.ReplaceAll(m, []byte("-"), []byte("."))))
		if err != nil {
			// A run of colons that is not an address can still end in one.
			if bytes.IndexByte(m, ':') >= 0 {
				return ipv4Only.ReplaceAllFunc(m, scrubIPv4)
			}
			return m
		}
		if public(a) {
			return []byte(placeholder)
		}
		return m
	})
}

func scrubIPv4(m []byte) []byte {
	a, err := netip.ParseAddr(string(bytes.ReplaceAll(m, []byte("-"), []byte("."))))
	if err == nil && public(a) {
		return []byte(placeholder)
	}
	return m
}

func scrubFile(src, dir string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	// #nosec G304 -- paths are the CI job's own evidence files.
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, filepath.Base(src)), scrub(data), info.Mode().Perm())
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: scrub-evidence DIR FILE...")
		os.Exit(2)
	}
	for _, src := range os.Args[2:] {
		if err := scrubFile(src, os.Args[1]); err != nil {
			fmt.Fprintf(os.Stderr, "scrub-evidence: %v\n", err)
			os.Exit(1)
		}
	}
}
