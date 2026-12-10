package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSyncPHPShieldExemptListWritesResolvedHomes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shield", "exempt")
	prevOwner := phpShieldListOwner
	phpShieldListOwner = os.Geteuid()
	t.Cleanup(func() { phpShieldListOwner = prevOwner })
	prevPath, prevResolve := phpShieldExemptListPath, resolveShieldExemptHome
	t.Cleanup(func() { phpShieldExemptListPath, resolveShieldExemptHome = prevPath, prevResolve })
	phpShieldExemptListPath = path
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.Mkdir(home, 0755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(home, "index.php")
	if err := os.WriteFile(script, nil, 0644); err != nil {
		t.Fatal(err)
	}
	resolveShieldExemptHome = func(name string) (string, error) {
		if name == "alice" {
			return home, nil
		}
		return "", errors.New("unknown account")
	}

	syncPHPShieldExemptList([]string{"alice", "ghost"})
	data, err := os.ReadFile(path)
	if err != nil || string(data) != home+"\n" {
		t.Fatalf("list = %q, %v", data, err)
	}

	if !phpShieldExemptScript(script) || phpShieldExemptScript("/home/ghost/public_html/x.php") {
		t.Fatal("event attribution does not follow the written list")
	}

	outside := filepath.Join(t.TempDir(), "external.php")
	if err := os.WriteFile(outside, nil, 0644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(home, "alias.php")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if phpShieldExemptScript(link) || phpShieldExemptScript(filepath.Join(home, "absent.php")) {
		t.Error("exemption requires a script inside the approved home")
	}

	// Removing the last exemption must empty the list the Shield reads.
	syncPHPShieldExemptList(nil)
	if phpShieldExemptScript(script) {
		t.Fatal("removed exemption still attributed")
	}
	if data, err := os.ReadFile(path); err != nil || len(data) != 0 {
		t.Fatalf("list = %q, %v; want empty", data, err)
	}
}
