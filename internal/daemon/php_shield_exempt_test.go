package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSyncPHPShieldExemptListWritesResolvedHomes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shield", "exempt")
	prevPath, prevResolve := phpShieldExemptListPath, resolveShieldExemptHome
	t.Cleanup(func() { phpShieldExemptListPath, resolveShieldExemptHome = prevPath, prevResolve })
	phpShieldExemptListPath = path
	resolveShieldExemptHome = func(name string) (string, error) {
		if name == "alice" {
			return "/home/alice", nil
		}
		return "", errors.New("unknown account")
	}

	syncPHPShieldExemptList([]string{"alice", "ghost"})
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "/home/alice\n" {
		t.Fatalf("list = %q, %v", data, err)
	}

	if !phpShieldExemptScript("/home/alice/public_html/x.php") || phpShieldExemptScript("/home/ghost/public_html/x.php") {
		t.Fatal("event attribution does not follow the written list")
	}

	// Removing the last exemption must empty the list the Shield reads.
	syncPHPShieldExemptList(nil)
	if phpShieldExemptScript("/home/alice/public_html/x.php") {
		t.Fatal("removed exemption still attributed")
	}
	if data, err := os.ReadFile(path); err != nil || len(data) != 0 {
		t.Fatalf("list = %q, %v; want empty", data, err)
	}
}
