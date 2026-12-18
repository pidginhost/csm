package firewall

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func writeModules(t *testing.T, names ...string) {
	t.Helper()
	var table string
	for _, name := range names {
		table += name + " 16384 0 - Live 0x0000000000000000\n"
	}
	if err := os.WriteFile(procModulesPath, []byte(table), 0o600); err != nil {
		t.Fatal(err)
	}
}

func ownModuleNames(statePath string) []string {
	var names []string
	for name := range OwnModules(statePath) {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// Only a packet filter module that appeared during the load is CSM's own.
func TestRecordOwnModules(t *testing.T) {
	previous := procModulesPath
	t.Cleanup(func() { procModulesPath = previous })
	procModulesPath = filepath.Join(t.TempDir(), "modules")
	state := t.TempDir()
	dir := filepath.Join(state, "firewall")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	if got := OwnModules(state); len(got) != 0 {
		t.Fatalf("no load yet, got %v", got)
	}

	writeModules(t, "ext4", "nf_tables")
	before := loadedModules()
	writeModules(t, "ext4", "nf_tables", "nft_ct", "nf_conntrack", "libcrc32c", "rootkit", "algif_aead", "nftx")
	recordOwnModules(dir, before)
	if got, want := ownModuleNames(state), []string{"libcrc32c", "nf_conntrack", "nft_ct"}; !slices.Equal(got, want) {
		t.Fatalf("first load: got %v, want %v", got, want)
	}

	// A later load adds to the list and a load that brings nothing keeps it.
	before = loadedModules()
	writeModules(t, "ext4", "nf_tables", "nft_ct", "nft_limit")
	recordOwnModules(dir, before)
	recordOwnModules(dir, loadedModules())
	if got, want := ownModuleNames(state), []string{"libcrc32c", "nf_conntrack", "nft_ct", "nft_limit"}; !slices.Equal(got, want) {
		t.Fatalf("second load: got %v, want %v", got, want)
	}

	// Without a list from before the load nothing can be attributed.
	writeModules(t, "nft_log")
	recordOwnModules(dir, nil)
	if got := ownModuleNames(state); slices.Contains(got, "nft_log") {
		t.Fatalf("module attributed without a starting list: %v", got)
	}
}

// The saved list can only name packet filter modules, whatever it holds.
func TestOwnModulesIgnoresOtherNames(t *testing.T) {
	state := t.TempDir()
	dir := filepath.Join(state, "firewall")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ownModulesFile), []byte(`["nft_ct","rootkit","algif_aead"]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, want := ownModuleNames(state), []string{"nft_ct"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if err := os.WriteFile(filepath.Join(dir, ownModulesFile), []byte(`not json`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := OwnModules(state); len(got) != 0 {
		t.Fatalf("unreadable list: got %v", got)
	}
}
