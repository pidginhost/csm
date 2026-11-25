package main

import (
	"bufio"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// documentationAsPublic uses documentation addresses for both redacted and
// exempt peers. The upper half of the last test network stays exempt.
func documentationAsPublic(t *testing.T) {
	t.Helper()
	saved := keep
	keep = []netip.Prefix{netip.MustParsePrefix("203.0.113.128/25")}
	t.Cleanup(func() { keep = saved })
}

func ipv4PTR(ip string) string {
	octets := strings.Split(ip, ".")
	slices.Reverse(octets)
	return strings.Join(octets, ".") + ".in-addr.arpa"
}

func TestScrub(t *testing.T) {
	documentationAsPublic(t)
	for _, tc := range []struct{ name, in, want string }{
		{"public IPv4", "Failed password for root from 192.0.2.10 port 22", "Failed password for root from <public-ip> port 22"},
		{"public IPv4 with port", "connect to 198.51.100.7:443 failed", "connect to <public-ip>:443 failed"},
		{"dashed public IPv4 in a host name", "host 203-0-113-9.example.net started", "host <public-ip>.example.net started"},
		{"glued IPv4", "peer192.0.2.10xyz", "peer<public-ip>xyz"},
		{"padded IPv4", "192.000.002.010", "<public-ip>"},
		{"extra zero padding", "192.0000.00002.0010", "<public-ip>"},
		{"padded dashed IPv4", "peer192-000-002-010.test", "peer<public-ip>.test"},
		{"scoped uppercase IPv6", "[2001:DB8::A%eth0]:443", "[<public-ip>]:443"},
		{"full IPv6", "2001:DB8:1:2:3:4:5:6", "<public-ip>"},
		{"IPv6 after label", "host:2001:DB8::1", "host:<public-ip>"},
		{"padded mapped IPv4", "::FFFF:192.000.002.010", "<public-ip>"},
		{"public IPv6", "peer 2001:db8:4700::1111 blocked", "peer <public-ip> blocked"},
		{"bracketed public IPv6", "dial [2001:db8::1]:443", "dial [<public-ip>]:443"},
		{"IPv4-mapped public IPv6", "from ::ffff:192.0.2.10 accepted", "from <public-ip> accepted"},
		{"IPv4 after a colon run that is not an address", "id a1:b2:192.0.2.10 seen", "id a1:b2:<public-ip> seen"},
		{"exempt range stays", "bind 203.0.113.200", "bind 203.0.113.200"},
		{"peer in a numeric hostname", "203.0.113.192-000-002-010.example.test", "203.0.113.<public-ip>.example.test"},
		{"mapped peer in a numeric hostname", "::FFFF:203.0.113.192-000-002-010.example.test", "::FFFF:203.0.113.<public-ip>.example.test"},
		{"reverse IPv4", strings.ToUpper(ipv4PTR("192.0.2.10")) + ".", "<public-ip>."},
		{"reverse IPv6", "A." + strings.Repeat("0.", 23) + "8.B.D.0.1.0.0.2.IP6.ARPA.", "<public-ip>."},
		{"times and dates stay", "2026-11-25T12:39:41Z 12:39:41 2026-11-25", "2026-11-25T12:39:41Z 12:39:41 2026-11-25"},
		{"not an address", "version 300.1.2.3 and 1-2-3", "version 300.1.2.3 and 1-2-3"},
		{"several on one line", "192.0.2.10 -> 198.51.100.7", "<public-ip> -> <public-ip>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(scrub([]byte(tc.in))); got != tc.want {
				t.Fatalf("scrub(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestScrubKeepsDocumentationRanges(t *testing.T) {
	in := "test 192.0.2.10 198.51.100.7 203.0.113.9 2001:db8::5 " + ipv4PTR("192.0.2.10")
	if got := string(scrub([]byte(in))); got != in {
		t.Fatalf("documentation addresses changed: %q", got)
	}
}

func TestScrubFileIntoDir(t *testing.T) {
	documentationAsPublic(t)
	src := filepath.Join(t.TempDir(), "journal.log")
	if err := os.WriteFile(src, []byte("from 192.0.2.10\nfrom 203.0.113.200\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if err := scrubFile(src, out); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(out, "journal.log"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "from <public-ip>\nfrom 203.0.113.200\n" {
		t.Fatalf("copy not scrubbed: %q", got)
	}
	info, err := os.Stat(filepath.Join(out, "journal.log"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode changed to %v", info.Mode().Perm())
	}
	// The raw file stays where it was; only the scrubbed copy is evidence.
	raw, err := os.ReadFile(src)
	if err != nil || string(raw) != "from 192.0.2.10\nfrom 203.0.113.200\n" {
		t.Fatalf("raw file changed: %q %v", raw, err)
	}
}

func TestScrubFileMissing(t *testing.T) {
	out := t.TempDir()
	if err := scrubFile(filepath.Join(t.TempDir(), "absent.log"), out); err == nil {
		t.Fatal("a missing evidence file must fail, not pass unscrubbed")
	}
	if entries, _ := os.ReadDir(out); len(entries) != 0 {
		t.Fatalf("missing source left %d files in the evidence directory", len(entries))
	}
}

// The job log streams through the scrubber, so each line must come out as
// soon as it is complete: a killed job keeps everything written before it.
func TestStreamWritesEachLineAtOnce(t *testing.T) {
	documentationAsPublic(t)
	in, feed := io.Pipe()
	out, sink := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- stream(in, sink); _ = sink.Close() }()
	lines := bufio.NewReader(out)

	if _, err := feed.Write([]byte("ssh: connect to host 192.0.2.10 port 22\n")); err != nil {
		t.Fatal(err)
	}
	got, err := lines.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if got != "ssh: connect to host <public-ip> port 22\n" {
		t.Fatalf("first line = %q", got)
	}
	// A final line without a newline is still scrubbed and written.
	if _, err = feed.Write([]byte("last from 198.51.100.7")); err != nil {
		t.Fatal(err)
	}
	_ = feed.Close()
	rest, err := io.ReadAll(lines)
	if err != nil {
		t.Fatal(err)
	}
	if string(rest) != "last from <public-ip>" {
		t.Fatalf("last line = %q", rest)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestOversizedEvidenceFailsWithoutPublishing(t *testing.T) {
	src := filepath.Join(t.TempDir(), "report.log")
	if err := os.WriteFile(src, []byte("first line\n"+strings.Repeat("x", 4<<20)+"192.0.2.10"), 0600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := scrubFile(src, dir); err == nil {
		t.Fatal("accepted an unbounded evidence line")
	}
	if _, err := os.Stat(filepath.Join(dir, "report.log")); !os.IsNotExist(err) {
		t.Fatalf("partial report published: %v", err)
	}
}

// "This network", the reserved class E range and IPv6 outside 2000::/3 are
// never assigned to a host, so they name no one; Go counts them as global
// unicast.
func TestScrubKeepsReservedRanges(t *testing.T) {
	documentationAsPublic(t)
	for _, in := range []string{"from 0.0.0.7", "from 240.0.0.1", "from 255.255.255.254", "from 4000::1", "from ::ffff:0",
		"0-0-0-000-0-70020-0-0-0", "::ffff:0.192.0.2.10.0", "::ffff:100:0.192.0.2.10.0"} {
		once := string(scrub([]byte(in)))
		if strings.Contains(in, " ") && once != in {
			t.Errorf("reserved address changed: %q -> %q", in, once)
		}
		if twice := string(scrub([]byte(once))); twice != once {
			t.Errorf("scrub is not stable: %q -> %q -> %q", in, once, twice)
		}
	}
}

// A number is one label: an address never starts in the middle of it.
func TestScrubDoesNotSplitNumbers(t *testing.T) {
	documentationAsPublic(t)
	for _, tc := range []struct{ in, want string }{
		{"1-0-0-7020-0-0-0", "1-0-0-7020-0-0-0"},
		{"build 4192.0.2.10", "build 4192.0.2.10"},
		{"ip=192.0.2.10", "ip=<public-ip>"},
		{"host192-0-2-10.example.net", "host<public-ip>.example.net"},
	} {
		once := string(scrub([]byte(tc.in)))
		if once != tc.want {
			t.Errorf("scrub(%q) = %q, want %q", tc.in, once, tc.want)
		}
		if twice := string(scrub([]byte(once))); twice != once {
			t.Errorf("scrub is not stable: %q -> %q -> %q", tc.in, once, twice)
		}
	}
}
