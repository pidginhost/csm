package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

// documentationAsPublic makes the documentation ranges count as public for
// the test, so the cases can use them as stand-ins for real public addresses.
func documentationAsPublic(t *testing.T) {
	t.Helper()
	saved := keep
	keep = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}
	t.Cleanup(func() { keep = saved })
}

func TestScrub(t *testing.T) {
	documentationAsPublic(t)
	for _, tc := range []struct{ name, in, want string }{
		{"public IPv4", "Failed password for root from 192.0.2.10 port 22", "Failed password for root from <public-ip> port 22"},
		{"public IPv4 with port", "connect to 198.51.100.7:443 failed", "connect to <public-ip>:443 failed"},
		{"dashed public IPv4 in a host name", "host 203-0-113-9.example.net started", "host <public-ip>.example.net started"},
		{"public IPv6", "peer 2001:db8:4700::1111 blocked", "peer <public-ip> blocked"},
		{"bracketed public IPv6", "dial [2001:db8::1]:443", "dial [<public-ip>]:443"},
		{"IPv4-mapped public IPv6", "from ::ffff:192.0.2.10 accepted", "from <public-ip> accepted"},
		{"IPv4 after a colon run that is not an address", "id a1:b2:192.0.2.10 seen", "id a1:b2:<public-ip> seen"},
		{"private and loopback stay", "bind 127.0.0.1 10.0.0.1 172.16.0.1 192.168.1.1 ::1 fe80::1 fd00::1", "bind 127.0.0.1 10.0.0.1 172.16.0.1 192.168.1.1 ::1 fe80::1 fd00::1"},
		{"shared address space stays", "cgnat 100.64.0.1", "cgnat 100.64.0.1"},
		{"unspecified stays", "listen 0.0.0.0 and ::", "listen 0.0.0.0 and ::"},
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
	in := "test 192.0.2.10 198.51.100.7 203.0.113.9 2001:db8::5"
	if got := string(scrub([]byte(in))); got != in {
		t.Fatalf("documentation addresses changed: %q", got)
	}
}

func TestScrubFileIntoDir(t *testing.T) {
	documentationAsPublic(t)
	src := filepath.Join(t.TempDir(), "journal.log")
	if err := os.WriteFile(src, []byte("from 192.0.2.10\nfrom 10.0.0.1\n"), 0o600); err != nil {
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
	if string(got) != "from <public-ip>\nfrom 10.0.0.1\n" {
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
	if err != nil || string(raw) != "from 192.0.2.10\nfrom 10.0.0.1\n" {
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
