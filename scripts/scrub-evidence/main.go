// scrub-evidence writes copies of release evidence files into a directory
// with every public IP address replaced, or with "-" filters stdin to stdout.
// The cPanel release test runs on a long-lived internet-facing host, so its
// journal and logs record third-party addresses; documentation, private,
// loopback and other non-global addresses stay readable. Raw files stay
// outside the retained artifacts, so an interrupted job never uploads an
// unscrubbed copy.
package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const placeholder = "<public-ip>"

var (
	addresses = addressPattern()
	keep      = []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("100.64.0.0/10"),
	}
)

// Enumerate the possible positions of "::". Matching legal group counts keeps
// a timestamp or a label ending in ":" from consuming the start of an address.
func addressPattern() *regexp.Regexp {
	const group = `[[:xdigit:]]{1,4}`
	const octet = `0*[0-9]{1,3}`
	const dotted = octet + `(?:\.` + octet + `){3}`
	const dashed = octet + `(?:-` + octet + `){3}`
	v6 := []string{strings.Repeat(group+":", 7) + group, strings.Repeat(group+":", 6) + dotted}
	for left := 0; left < 8; left++ {
		prefix := strings.TrimSuffix(strings.Repeat(group+":", left), ":") + "::"
		v6 = append(v6, prefix)
		// The compressed part accounts for at least one of the eight groups.
		right := 7 - left
		if right >= 1 {
			v6 = append(v6, prefix+fmt.Sprintf(`(?:%s:){0,%d}%s`, group, right-1, group))
		}
		if right >= 2 {
			v6 = append(v6, prefix+fmt.Sprintf(`(?:%s:){0,%d}%s`, group, right-2, dotted))
		}
	}
	pattern := regexp.MustCompile("(?:" + strings.Join(v6, "|") + ")|" + dotted + "|" + dashed)
	pattern.Longest()
	return pattern
}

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

// netip rejects zero-padded octets. Logs and reverse-DNS names can spell
// them that way even in the dotted tail of an IPv6 address.
func parseAddress(token string) (netip.Addr, error) {
	token = strings.ReplaceAll(token, "-", ".")
	if strings.Contains(token, ".") {
		start := strings.LastIndexByte(token, ':') + 1
		octets := strings.Split(token[start:], ".")
		for i, octet := range octets {
			octets[i] = strings.TrimLeft(octet, "0")
			if octets[i] == "" {
				octets[i] = "0"
			}
		}
		token = token[:start] + strings.Join(octets, ".")
	}
	return netip.ParseAddr(token)
}

var zone = regexp.MustCompile(`^%[a-zA-Z0-9_.~-]+`)

func scrub(b []byte) []byte {
	var out bytes.Buffer
	for {
		match := addresses.FindIndex(b)
		if match == nil {
			out.Write(b)
			return out.Bytes()
		}
		start, end := match[0], match[1]
		out.Write(b[:start])
		addr, err := parseAddress(string(b[start:end]))
		if err == nil && public(addr) {
			out.WriteString(placeholder)
			if addr.Is6() {
				end += len(zone.Find(b[end:]))
			}
		} else {
			// An invalid dotted quad may overlap a valid address to its right.
			if err != nil {
				end = start + 1 + bytes.IndexAny(b[start:end], ".:-")
			}
			out.Write(b[start:end])
		}
		b = b[end:]
	}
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

// stream copies r to w one line at a time with public addresses replaced.
// Addresses never span lines, and writing each line as it completes keeps a
// killed job's log up to the moment it died.
func stream(r io.Reader, w io.Writer) error {
	lines := bufio.NewReader(r)
	for {
		line, err := lines.ReadBytes('\n')
		if len(line) > 0 {
			if _, werr := w.Write(scrub(line)); werr != nil {
				return werr
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "-" {
		if err := stream(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "scrub-evidence: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: scrub-evidence - | scrub-evidence DIR FILE...")
		os.Exit(2)
	}
	for _, src := range os.Args[2:] {
		if err := scrubFile(src, os.Args[1]); err != nil {
			fmt.Fprintf(os.Stderr, "scrub-evidence: %v\n", err)
			os.Exit(1)
		}
	}
}
