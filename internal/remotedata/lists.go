package remotedata

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
)

// A list travels as one canonical address or range per line. Ranges keep
// their host bits: some callers judge a range by the address it was given as.

// BotRanges reads a crawler vendor's range feed. Entries that are not ranges
// are left out.
func BotRanges(ctx context.Context, body io.Reader) ([]netip.Prefix, error) {
	return readRanges(ctx, KindBotRanges, body)
}

// CloudflareRanges reads one of Cloudflare's range lists.
func CloudflareRanges(ctx context.Context, body io.Reader) ([]netip.Prefix, error) {
	return readRanges(ctx, KindCloudflare, body)
}

// CountryRanges reads one country's range list.
func CountryRanges(ctx context.Context, body io.Reader) ([]netip.Prefix, error) {
	return readRanges(ctx, KindCountry, body)
}

// ThreatFeed reads a threat feed of addresses and ranges.
func ThreatFeed(ctx context.Context, body io.Reader) ([]netip.Addr, []netip.Prefix, error) {
	return readList(ctx, KindThreatFeed, body)
}

func readRanges(ctx context.Context, kind Kind, body io.Reader) ([]netip.Prefix, error) {
	_, nets, err := readList(ctx, kind, body)
	return nets, err
}

func readList(ctx context.Context, kind Kind, body io.Reader) (addrs []netip.Addr, nets []netip.Prefix, err error) {
	err = read(ctx, Request{Kind: kind}, body, func(reply []byte) error {
		var checkErr error
		addrs, nets, checkErr = checkList(reply, kind == KindThreatFeed)
		return checkErr
	})
	if err != nil {
		return nil, nil, err
	}
	return addrs, nets, nil
}

func checkList(reply []byte, withAddrs bool) (addrs []netip.Addr, nets []netip.Prefix, err error) {
	for raw := range bytes.Lines(reply) {
		// A full IPv6 address, slash, three mask digits and newline.
		if len(raw) > len("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128\n") {
			return nil, nil, errors.New("oversized address record")
		}
		line, whole := strings.CutSuffix(string(raw), "\n")
		if !whole {
			return nil, nil, errors.New("list ends inside a record")
		}
		if strings.Contains(line, "/") {
			prefix, err := netip.ParsePrefix(line)
			if err != nil || prefix.String() != line {
				return nil, nil, errors.New("noncanonical range")
			}
			nets = append(nets, prefix)
			continue
		}
		addr, addrErr := netip.ParseAddr(line)
		if !withAddrs || addrErr != nil || addr.Zone() != "" || addr.String() != line {
			return nil, nil, fmt.Errorf("record %q is not in canonical form", CleanText(line))
		}
		addrs = append(addrs, addr)
	}
	return addrs, nets, nil
}

// addRange adds a range to a reply, unless text is not one.
func addRange(out *bytes.Buffer, text string) {
	// ParseCIDR accepts zero-padded lengths used in feeds. Keep the
	// original address, including a mapped marker lost by masking.
	ip, network, err := net.ParseCIDR(strings.TrimSpace(text))
	if err != nil {
		return
	}
	ones, bits := network.Mask.Size()
	addr, _ := netip.AddrFromSlice(ip)
	if bits == 32 {
		addr = addr.Unmap()
	}
	out.WriteString(netip.PrefixFrom(addr, ones).String())
	out.WriteByte('\n')
}

func parseBotRanges(_ Request, body io.Reader) ([]byte, error) {
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, err
	}
	var feed struct {
		Prefixes []struct {
			IPv4 string `json:"ipv4Prefix"`
			IPv6 string `json:"ipv6Prefix"`
		} `json:"prefixes"`
	}
	if err := json.Unmarshal(data, &feed); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	for _, p := range feed.Prefixes {
		addRange(&out, p.IPv4)
		addRange(&out, p.IPv6)
	}
	return out.Bytes(), nil
}

func parseCloudflare(_ Request, body io.Reader) ([]byte, error) {
	return parseRangeLines(body, bufio.MaxScanTokenSize)
}

// A country list is long, and one odd line in it is only skipped.
func parseCountry(_ Request, body io.Reader) ([]byte, error) {
	return parseRangeLines(body, MaxReplyBytes)
}

func parseRangeLines(body io.Reader, maxLine int) ([]byte, error) {
	var out bytes.Buffer
	err := eachLine(body, maxLine, func(line string) { addRange(&out, line) })
	return out.Bytes(), err
}

func parseThreatFeed(_ Request, body io.Reader) ([]byte, error) {
	var out bytes.Buffer
	err := eachLine(body, bufio.MaxScanTokenSize, func(line string) {
		if i := strings.IndexAny(line, ";#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if strings.Contains(line, "/") {
			addRange(&out, line)
			return
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			return
		}
		if addr, err := netip.ParseAddr(fields[0]); err == nil && addr.Zone() == "" {
			out.WriteString(addr.String())
			out.WriteByte('\n')
		}
	})
	return out.Bytes(), err
}

// eachLine calls visit with every line of body, and fails on one longer than
// maxLine: what follows it would be missing from the list.
func eachLine(body io.Reader, maxLine int, visit func(string)) error {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(nil, maxLine)
	for scanner.Scan() {
		visit(strings.TrimSpace(scanner.Text()))
	}
	return scanner.Err()
}
