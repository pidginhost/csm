package firewall

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/atomicio"
)

const ownModulesFile = "own_modules.json"

// procModulesPath is a variable so tests can point at a fixture.
var procModulesPath = "/proc/modules"

// OwnModules lists the kernel modules that appeared while CSM loaded its own
// ruleset. The kernel module check reports those at a lower severity. The
// list is kept on disk because the daemon can restart between the load and
// the next module scan.
func OwnModules(statePath string) map[string]bool {
	var names []string
	data, err := os.ReadFile(filepath.Join(statePath, "firewall", ownModulesFile)) // #nosec G304 -- fixed name under CSM's state directory
	if err != nil || json.Unmarshal(data, &names) != nil {
		return nil
	}
	own := make(map[string]bool, len(names))
	for _, name := range names {
		// The file is CSM's own, but never let it excuse anything else.
		if packetFilterModule(name) {
			own[name] = true
		}
	}
	return own
}

// packetFilterModule reports whether the kernel can load mod for an nftables
// ruleset.
func packetFilterModule(mod string) bool {
	return mod == "libcrc32c" || mod == "nfnetlink" ||
		strings.HasPrefix(mod, "nf_") || strings.HasPrefix(mod, "nft_") || strings.HasPrefix(mod, "nfnetlink_")
}

func loadedModules() []string {
	data, err := os.ReadFile(procModulesPath) // #nosec G304 -- fixed kernel table, replaced only by tests
	if err != nil {
		return nil
	}
	var names []string
	for _, line := range strings.Split(string(data), "\n") {
		if fields := strings.Fields(line); len(fields) > 0 {
			names = append(names, fields[0])
		}
	}
	return names
}

// recordOwnModules saves the packet filter modules loaded since before was
// read. firewallDir is the engine's own state directory. Only names the
// kernel loads for nftables rules are kept, so another module loaded at the
// same moment is still reported in full.
func recordOwnModules(firewallDir string, before []string) {
	if before == nil {
		return // the module list was unreadable, so nothing can be attributed
	}
	var names []string
	for _, mod := range loadedModules() {
		if packetFilterModule(mod) && !slices.Contains(before, mod) {
			names = append(names, mod)
		}
	}
	if len(names) == 0 {
		return
	}
	for name := range OwnModules(filepath.Dir(firewallDir)) {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	_ = atomicio.AtomicWriteJSON(filepath.Join(firewallDir, ownModulesFile), 0o600, names)
}
