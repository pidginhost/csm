//go:build linux

package firewall

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// --- containsIP edge cases not already covered --------------------------

func TestContainsIPMalformedCIDRIsSkipped(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "ZZ.cidr")
	// Mix of malformed and valid - valid must still match
	body := strings.Join([]string{
		"malformed",
		"999.999.999.0/24",
		"203.0.113.0/24",
	}, "\n")
	if err := os.WriteFile(file, []byte(body), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	ip := []byte{203, 0, 113, 5}
	if !containsIP(file, ip) {
		t.Error("should still find IP in valid CIDR after skipping malformed")
	}
}

func TestContainsIPPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read regardless of mode")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "NO.cidr")
	if err := os.WriteFile(file, []byte("203.0.113.0/24\n"), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := os.Chmod(file, 0o000); err != nil {
		t.Skipf("chmod: %v", err)
	}
	defer func() { _ = os.Chmod(file, 0o600) }()

	ip := []byte{203, 0, 113, 5}
	if containsIP(file, ip) {
		t.Error("unreadable file should return false")
	}
}

// --- LookupIP: file that exists but yields no match ----------------------

func TestLookupIPFileWithCIDRButNoMatch(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "US.cidr"), []byte("198.51.100.0/24\n"), 0600)
	_ = os.WriteFile(filepath.Join(dir, "DE.cidr"), []byte("192.0.2.0/24\n"), 0600)

	if got := LookupIP(dir, "10.1.2.3"); len(got) != 0 {
		t.Errorf("got %v, want empty", got)
	}
}

// LookupIP skips non-.cidr files and directories; ensure .txt sibling is
// ignored even when it contains a matching CIDR.
func TestLookupIPIgnoresNonCIDRSuffix(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "readme.txt"), []byte("203.0.113.0/24\n"), 0600)
	_ = os.WriteFile(filepath.Join(dir, "US.cidr"), []byte("203.0.113.0/24\n"), 0600)

	matches := LookupIP(dir, "203.0.113.5")
	if len(matches) != 1 || matches[0] != "US" {
		t.Errorf("got %v, want [US]", matches)
	}
}
