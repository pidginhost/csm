package checks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// withJailMountRoots points the jail mount helpers at roots for a test.
func withJailMountRoots(t *testing.T, roots ...string) {
	t.Helper()
	old := jailMountRoots
	jailMountRoots = func() []string { return roots }
	t.Cleanup(func() { jailMountRoots = old })
}

func TestInJailMount(t *testing.T) {
	withJailMountRoots(t, "/home/virtfs")
	cases := map[string]bool{
		"/home/virtfs":                         true,
		"/home/virtfs/":                        true,
		"/home/virtfs/alice/opt/alt/x.php":     true,
		"/home/virtfsx/public_html/index.php":  false,
		"/home/alice/public_html/virtfs/a.php": false,
		"/home/alice/home/virtfs/a.php":        false,
		"/home":                                false,
	}
	for path, want := range cases {
		if got := InJailMount(path); got != want {
			t.Errorf("InJailMount(%q) = %v, want %v", path, got, want)
		}
	}
}

// A panel's jailed-shell tree sits beside the account homes and bind-mounts
// the host's own /usr, /opt and /etc. Listing it as an account made every
// scanner read system files through it.
func TestScanHomeDirsExcludeJailMountRoot(t *testing.T) {
	withAccountHomeRoots(t, "/home")
	withJailMountRoots(t, "/home/virtfs")
	withMockOS(t, &mockOS{
		readDir: func(name string) ([]os.DirEntry, error) {
			if name == "/home" {
				return []os.DirEntry{
					fakeDirEntry{fakeFileInfo{name: "alice"}},
					fakeDirEntry{fakeFileInfo{name: "virtfs"}},
				}, nil
			}
			return nil, os.ErrNotExist
		},
	})
	entries, err := GetScanHomeDirs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "alice" {
		t.Fatalf("scan homes = %v, want only alice", entries)
	}
	homes, err := readAccountHomes()
	if err != nil {
		t.Fatal(err)
	}
	if len(homes) != 1 || homes[0].Name() != "alice" {
		t.Fatalf("account homes = %v, want only alice", homes)
	}
}

func TestAccountHomeGlobSkipsJailMountMatches(t *testing.T) {
	withAccountHomeRoots(t, "/home")
	withJailMountRoots(t, "/home/virtfs")
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			if pattern == "/home/*/*/wp-config.php" {
				return []string{"/home/alice/blog/wp-config.php", "/home/virtfs/alice/wp-config.php"}, nil
			}
			return nil, nil
		},
	})
	got, err := accountHomeGlob("*/*/wp-config.php")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "/home/alice/blog/wp-config.php" {
		t.Fatalf("glob matches = %v, want only the account file", got)
	}
}

func TestAccountRootOfRejectsJailMountPaths(t *testing.T) {
	withAccountHomeRoots(t, "/home")
	withJailMountRoots(t, "/home/virtfs")
	if root, account, ok := accountRootOf("/home/virtfs/alice/usr/share/x.php"); ok {
		t.Fatalf("jail mount path resolved to account %q under %q", account, root)
	}
	if _, account, ok := accountRootOf("/home/alice/public_html/x.php"); !ok || account != "alice" {
		t.Fatalf("account path resolved to %q, ok=%v; want alice", account, ok)
	}
}

func TestFixPathRefusesJailMount(t *testing.T) {
	withAccountHomeRoots(t, "/home")
	withJailMountRoots(t, "/home/virtfs")
	_, err := sanitizeFixPath("/home/virtfs/alice/opt/alt/php74/doc/x.php", []string{"/home"})
	if !errors.Is(err, errFileResponseRefused) {
		t.Fatalf("sanitizeFixPath error = %v, want a refusal", err)
	}
	if _, err := sanitizeFixPath("/home/alice/public_html/x.php", []string{"/home"}); err != nil {
		t.Fatalf("account path refused: %v", err)
	}
}

// The file below is a system file seen through the jail tree: moving it to
// quarantine removes it from the host.
func TestAutoQuarantineLeavesJailMountFilesInPlace(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	jail := filepath.Join(home, "virtfs")
	withAccountHomeRoots(t, home)
	withJailMountRoots(t, jail)
	qdir := filepath.Join(tmp, "quarantine")
	withAutoRespQuarantineDir(t, qdir)

	src := filepath.Join(jail, "alice", "opt", "alt", "php74", "doc", "wizard.php")
	if err := os.MkdirAll(filepath.Dir(src), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("<?php evil"), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.QuarantineFiles = true
	findings := []alert.Finding{{
		Check:    "obfuscated_php",
		Severity: alert.Critical,
		FilePath: src,
		Message:  "Obfuscated/malicious PHP detected: " + src,
	}}
	actions := AutoQuarantineFiles(cfg, findings)

	if _, err := os.Stat(src); err != nil {
		t.Fatalf("file under the jail mount was moved: %v", err)
	}
	for _, a := range actions {
		if a.RemediationStatus == "quarantined" {
			t.Fatalf("quarantine action recorded for a jail mount file: %+v", a)
		}
	}
	if entries, _ := os.ReadDir(qdir); len(entries) != 0 {
		t.Fatalf("quarantine holds %d entries, want none", len(entries))
	}
	if len(actions) != 1 || actions[0].Check != "auto_response_paused" || actions[0].DedupKey != "jail_mount" {
		t.Fatalf("actions = %+v, want one jail_mount refusal notice", actions)
	}
}
