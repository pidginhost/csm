package adapter

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/eximlock"
)

func TestVerifyGuardRemoved(t *testing.T) {
	a, _ := testAdapter(t)
	if err := a.VerifyRemoved(""); err != nil {
		t.Fatal(err)
	}
	for _, partial := range []string{routerBegin, transportEnd, "csm_forward_guard:", "csm_forward_hold:"} {
		if err := a.VerifyRemoved(partial); err == nil {
			t.Errorf("ignored %q in generated config", partial)
		}
		if err := os.WriteFile(a.localConf, []byte(partial), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := a.VerifyRemoved(""); err == nil {
			t.Errorf("ignored %q in local config", partial)
		}
		if err := os.WriteFile(a.localConf, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPurgeGuardStateKeepsSharedLockAndAntispamRequest(t *testing.T) {
	a, _ := testAdapter(t)
	dir := filepath.Dir(a.badIPsPath)
	if err := eximlock.With(dir, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(dir, "mutation.lock")
	before, err := os.Stat(lock)
	if err != nil {
		t.Fatal(err)
	}
	request := filepath.Join(dir, "antispam-request.json")
	for _, p := range []string{a.badIPsPath, a.requestPath(), request} {
		if err := os.WriteFile(p, []byte("null"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.PurgeState(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{a.badIPsPath, a.requestPath()} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("kept %s: %v", p, err)
		}
	}
	if after, err := os.Stat(lock); err != nil || !os.SameFile(before, after) {
		t.Fatal("shared lock was removed")
	}
	if b, err := os.ReadFile(request); err != nil || string(b) != "null" {
		t.Fatal("pending antispam workers can run again")
	}
}

func TestPurgeGuardStateRefusesLinkedDirectory(t *testing.T) {
	a, _ := testAdapter(t)
	outside := t.TempDir()
	path := filepath.Join(outside, filepath.Base(a.badIPsPath))
	if err := os.WriteFile(path, []byte("operator"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Dir(a.badIPsPath)); err != nil {
		t.Fatal(err)
	}
	if err := a.PurgeState(); err == nil {
		t.Fatal("accepted a symlink as the guard state directory")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "operator" {
		t.Fatal("lost file outside guard directory")
	}
}
