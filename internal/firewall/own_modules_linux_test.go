//go:build linux

package firewall

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/nftables"
)

// A module the kernel loads while the rules are being sent is recorded, also
// when the load then fails.
func TestRulesetLoadRecordsOwnModules(t *testing.T) {
	previous := procModulesPath
	t.Cleanup(func() { procModulesPath = previous })
	procModulesPath = filepath.Join(t.TempDir(), "modules")
	state := t.TempDir()
	dir := filepath.Join(state, "firewall")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	writeModules(t, "ext4")
	e := &Engine{
		cfg:       &FirewallConfig{},
		statePath: dir,
		listTables: func() ([]*nftables.Table, error) {
			writeModules(t, "ext4", "nf_tables", "rootkit")
			return nil, errors.New("netlink: ENOBUFS")
		},
	}
	if err := e.Apply(); err == nil {
		t.Fatal("Apply succeeded with a failed table listing")
	}
	own := OwnModules(state)
	if !own["nf_tables"] || len(own) != 1 {
		t.Fatalf("got %v, want only nf_tables", own)
	}
}
