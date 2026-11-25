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
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
	reverse := `(?i:(?:[[:xdigit:]]\.){32}ip6\.arpa|` + dotted + `\.in-addr\.arpa)`
	pattern := regexp.MustCompile(reverse + "|(?:" + strings.Join(v6, "|") + ")|" + dotted + "|" + dashed)
	pattern.Longest()
	return pattern
}

// Go counts these as global unicast, but no host is ever addressed from them:
// "this network", the reserved class E range, and IPv6 outside 2000::/3.
var (
	reserved = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
	assignedIPv6 = netip.MustParsePrefix("2000::/3")
)

func public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || (a.Is6() && !assignedIPv6.Contains(a)) {
		return false
	}
	for _, p := range reserved {
		if p.Contains(a) {
			return false
		}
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
	// PTR names list the octets or nibbles of the address in reverse order.
	lower := strings.ToLower(token)
	if name, ok := strings.CutSuffix(lower, ".ip6.arpa"); ok {
		nibbles := strings.Split(name, ".")
		slices.Reverse(nibbles)
		var raw [16]byte
		_, err := hex.Decode(raw[:], []byte(strings.Join(nibbles, "")))
		return netip.AddrFrom16(raw), err
	}
	if name, ok := strings.CutSuffix(lower, ".in-addr.arpa"); ok {
		labels := strings.Split(name, ".")
		slices.Reverse(labels)
		token = strings.Join(labels, ".")
	}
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

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// scrub repeats single passes until nothing changes. Replacing one token can
// leave its neighbour standing alone as an address, so a single pass is not
// enough. Each change removes digits and the placeholder cannot form an
// address, so the loop ends.
func scrub(b []byte) []byte {
	for {
		next := scrubOnce(b)
		if bytes.Equal(next, b) {
			return next
		}
		b = next
	}
}

func scrubOnce(b []byte) []byte {
	var out bytes.Buffer
	for {
		match := addresses.FindIndex(b)
		if match == nil {
			out.Write(b)
			return out.Bytes()
		}
		start, end := match[0], match[1]
		out.Write(b[:start])
		// A number is one label: an address cannot start in the middle of it.
		if n := out.Len(); n > 0 && isDigit(out.Bytes()[n-1]) && isDigit(b[start]) {
			out.WriteByte(b[start])
			b = b[start+1:]
			continue
		}
		addr, err := parseAddress(string(b[start:end]))
		if err == nil && public(addr) {
			out.WriteString(placeholder)
			if addr.Is6() && bytes.IndexByte(b[start:end], ':') >= 0 {
				end += len(zone.Find(b[end:]))
			}
		} else {
			// A numeric hostname label can be both the final octet of
			// an exempt network and the first octet of the peer.
			continues := end+1 < len(b) && (b[end] == '.' || b[end] == '-') &&
				b[end+1] >= '0' && b[end+1] <= '9'
			if err != nil {
				end = start + 1 + bytes.IndexAny(b[start:end], ".:-")
			} else if continues && b[end-1] >= '0' && b[end-1] <= '9' {
				token := b[start:end]
				sep := bytes.LastIndexByte(token, ':')
				if sep < 0 {
					sep = bytes.IndexAny(token, ".-")
				}
				end = start + sep + 1
			}
			out.Write(b[start:end])
		}
		b = b[end:]
	}
}

func scrubFile(src, dir string) (result error) {
	// #nosec G304 -- the CI job selects the evidence files.
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	// Retention globs must only see complete, scrubbed reports.
	staging, err := os.MkdirTemp(dir, ".scrub-*")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.RemoveAll(staging)) }()
	name := filepath.Base(src)
	tmp := filepath.Join(staging, name)
	// #nosec G304 -- the base name stays inside the private staging directory.
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, info.Mode().Perm())
	if err != nil {
		return err
	}
	err = stream(in, out)
	closeErr := out.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp, filepath.Join(dir, name))
}

// Keep line endings, including an unterminated final line. Bound memory when
// remote output omits its newline and fail the job on incomplete evidence.
func stream(r io.Reader, w io.Writer) error {
	const maxLine = 4 << 20
	lines := bufio.NewReaderSize(r, maxLine)
	for {
		line, err := lines.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			return fmt.Errorf("evidence line exceeds %d bytes", maxLine)
		}
		if err != nil && err != io.EOF {
			return err
		}
		if len(line) != 0 {
			if _, writeErr := w.Write(scrub(line)); writeErr != nil {
				return writeErr
			}
		}
		if err == io.EOF {
			return nil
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
