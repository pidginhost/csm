package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
)

// cPanel puts accounts on further home partitions (/home2). Doctor treats
// such a volume like a custom root: it fails until a write grant covers it.
func TestDoctorAccountRootAccessCoversHomeVolumes(t *testing.T) {
	volume, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(checks.SetAccountHomeRootsForTest([]string{"/home", volume}))
	oldRead, oldProbe := readAccountServiceAccess, accountServiceRootWritable
	t.Cleanup(func() { readAccountServiceAccess, accountServiceRootWritable = oldRead, oldProbe })
	grants := []string{"-/home"}
	readAccountServiceAccess = func() (accountServiceAccess, error) {
		return accountServiceAccess{ProtectSystem: "strict", MainPID: 42, WritePaths: grants}, nil
	}
	accountServiceRootWritable = func(_ uint32, path string) (bool, error) {
		if path != volume {
			t.Fatalf("probed %s, want only the home volume %s", path, volume)
		}
		return true, nil
	}

	got := doctorAccountRootAccess(validDoctorConfig())
	if len(got) != 1 || got[0].Status != "fail" || !strings.Contains(got[0].Message, volume) || got[0].Fix == "" {
		t.Fatalf("ungranted home volume: %+v", got)
	}
	grants = append(grants, volume)
	if got = doctorAccountRootAccess(validDoctorConfig()); len(got) != 1 || got[0].Status != "ok" {
		t.Fatalf("granted home volume: %+v", got)
	}
}

// A top-level directory is a write grant only for /home and the account
// roots, which include the registered home volumes.
func TestBroadServiceGrant(t *testing.T) {
	roots := []string{"/home", "/home2"}
	for path, broad := range map[string]bool{
		"":         true,
		"/":        true,
		"/etc":     true,
		"/home3":   true,
		"/home":    false,
		"/home2":   false,
		"/srv/csm": false,
		"/home2/x": false,
	} {
		if got := broadServiceGrant(path, roots); got != broad {
			t.Errorf("broadServiceGrant(%q) = %v, want %v", path, got, broad)
		}
	}
}

// The generated drop-in grants a registered home volume. Grants need a
// root-owned directory, so an unprivileged run can only see the refusal.
func TestSystemdRootsDropInGrantsHomeVolume(t *testing.T) {
	volume, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(checks.SetAccountHomeRootsForTest([]string{volume}))
	unit, err := systemdAccountRootsDropIn(validDoctorConfig())
	if os.Geteuid() != 0 {
		if err == nil {
			t.Fatalf("granted a directory the test user owns: %s", unit)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, directive := range []string{"ReadWritePaths=", "RequiresMountsFor="} {
		if !strings.Contains(unit, directive+quoteSystemdPath(volume)+"\n") {
			t.Fatalf("drop-in lacks %s for the home volume: %s", directive, unit)
		}
	}
}

func TestDoctorListsAllMissingHomeVolumeGrants(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	t.Cleanup(checks.SetAccountHomeRootsForTest([]string{first, second}))
	old := readAccountServiceAccess
	t.Cleanup(func() { readAccountServiceAccess = old })
	readAccountServiceAccess = func() (accountServiceAccess, error) {
		return accountServiceAccess{ProtectSystem: "strict"}, nil
	}
	var failures []string
	for _, check := range doctorAccountRootAccess(validDoctorConfig()) {
		if check.Status == "fail" {
			failures = append(failures, check.Message)
		}
	}
	message := strings.Join(failures, "\n")
	if !strings.Contains(message, first) || !strings.Contains(message, second) {
		t.Fatalf("missing grants for %s and %s, got %q", first, second, message)
	}
}
