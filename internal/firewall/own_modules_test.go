package firewall

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func mockModuleIDs(t *testing.T) {
	t.Helper()
	boot, inode := moduleBoot, moduleInode
	t.Cleanup(func() { moduleBoot, moduleInode = boot, inode })
	moduleBoot = func() string { return "boot" }
	moduleInode = func(string) uint64 { return 100 }
}

func moduleFixture(t *testing.T) (string, string) {
	t.Helper()
	previous := procModulesPath
	t.Cleanup(func() { procModulesPath = previous })
	procModulesPath = filepath.Join(t.TempDir(), "modules")
	mockModuleIDs(t)
	state := t.TempDir()
	dir := filepath.Join(state, "firewall")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	return state, dir
}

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
	state, dir := moduleFixture(t)

	if got := OwnModules(state); len(got) != 0 {
		t.Fatalf("no load yet, got %v", got)
	}

	writeModules(t, "ext4", "nf_tables")
	use := moduleUse{rules: true, limit: true}
	before := loadedModules()
	writeModules(t, "ext4", "nf_tables", "nft_ct", "nf_conntrack", "libcrc32c", "rootkit", "algif_aead", "nftx")
	use.record(dir, before)
	if got, want := ownModuleNames(state), []string{"libcrc32c", "nf_conntrack", "nft_ct"}; !slices.Equal(got, want) {
		t.Fatalf("first load: got %v, want %v", got, want)
	}

	// A later load adds to the list and a load that brings nothing keeps it.
	before = loadedModules()
	writeModules(t, "ext4", "nf_tables", "nft_ct", "nft_limit")
	use.record(dir, before)
	use.record(dir, loadedModules())
	if got, want := ownModuleNames(state), []string{"libcrc32c", "nf_conntrack", "nft_ct", "nft_limit"}; !slices.Equal(got, want) {
		t.Fatalf("second load: got %v, want %v", got, want)
	}

	moduleInode = func(name string) uint64 {
		if name == "nft_ct" {
			return 101
		}
		return 100
	}
	if got, want := ownModuleNames(state), []string{"libcrc32c", "nf_conntrack", "nft_limit"}; !slices.Equal(got, want) {
		t.Errorf("after module replacement got %v, want %v", got, want)
	}
	moduleBoot = func() string { return "new boot" }
	if got := OwnModules(state); len(got) != 0 {
		t.Errorf("after reboot got %v", got)
	}

	// Without a list from before the load nothing can be attributed.
	use.log = true
	writeModules(t, "nft_log")
	use.record(dir, nil)
	if got := ownModuleNames(state); slices.Contains(got, "nft_log") {
		t.Fatalf("module attributed without a starting list: %v", got)
	}
}

// The saved list can only name packet filter modules, whatever it holds.
func TestOwnModulesIgnoresOtherNames(t *testing.T) {
	mockModuleIDs(t)
	state := t.TempDir()
	dir := filepath.Join(state, "firewall")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ownModulesFile), []byte(`{"boot":"boot","inodes":{"nft_ct":100,"rootkit":100,"algif_aead":100,"nft_compat":100,"nfnetlink_queue":100}}`), 0o600); err != nil {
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

func TestOwnModulesOnlyRulesetDependencies(t *testing.T) {
	state, dir := moduleFixture(t)
	writeModules(t, "ext4")
	use := moduleUse{rules: true, limit: true}
	before := loadedModules()
	writeModules(t, "ext4", "nf_tables", "nft_compat", "nf_nat", "nfnetlink_queue", "nft_queue", "nf_conntrack_ftp")
	use.record(dir, before)
	if got := ownModuleNames(state); !slices.Equal(got, []string{"nf_tables"}) {
		t.Errorf("unrelated modules recorded: %v", got)
	}
}

func TestOwnModulesRejectsUnboundHistory(t *testing.T) {
	mockModuleIDs(t)
	state := t.TempDir()
	dir := filepath.Join(state, "firewall")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ownModulesFile), []byte(`["nf_tables"]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := OwnModules(state); len(got) != 0 {
		t.Fatalf("name from an unknown boot still demoted: %v", got)
	}
}

// Older kernels ship sets, counters and the log core as modules of their own.
func TestModuleUseCoversOlderKernelModules(t *testing.T) {
	for name, use := range map[string]moduleUse{
		"nf_tables_set": {rules: true},
		"nft_counter":   {counter: true},
		"nf_log_common": {log: true},
	} {
		if !use.needs(name) {
			t.Errorf("%s not attributed to the rules that load it", name)
		}
		if (moduleUse{}).needs(name) {
			t.Errorf("%s attributed to a load that installs no rules", name)
		}
	}
}
