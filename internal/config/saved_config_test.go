package config

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestSavedConfigTracksTheBytesItLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "csm.yaml")
	dir := t.TempDir()
	fragment := filepath.Join(dir, "ports.yaml")
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(path, "firewall:\n  smtp_ports: [25]\n")
	write(fragment, "firewall:\n  smtp_ports: [587]\n")
	key, load, err := SavedConfig(path, dir)
	if err != nil {
		t.Fatal(err)
	}
	write(path, "firewall:\n  smtp_ports: [465]\n")
	write(fragment, "firewall:\n  smtp_ports: [2525]\n")
	first, err := load()
	if err != nil || !slices.Equal(first.Firewall.SMTPPorts, []int{25, 587}) {
		t.Fatalf("the cached inputs changed before the merge: %v", err)
	}
	next, reload, err := SavedConfig(path, dir)
	if err != nil || key == next {
		t.Fatalf("edited files did not invalidate the cache: %v", err)
	}
	second, err := reload()
	if err != nil || !slices.Equal(second.Firewall.SMTPPorts, []int{465, 2525}) {
		t.Fatalf("did not load the edited files: %v", err)
	}
}
