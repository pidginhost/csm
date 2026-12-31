package firewall

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/atomicio"
)

const ownModulesFile = "own_modules.json"

var procModulesPath = "/proc/modules"

// A name can recur after a reboot or unload. Keep the kernel object's
// identity across daemon restarts, never just a permanent list of names.
type moduleEvidence struct {
	Boot   string            `json:"boot"`
	Inodes map[string]uint64 `json:"inodes"`
}

// Modules belong to the kernel, so in a container the host's id is the right one.
var moduleBoot = func() string {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

var moduleInode = func(name string) uint64 {
	var st unix.Stat_t
	if unix.Stat(filepath.Join("/sys/module", name), &st) != nil {
		return 0
	}
	return st.Ino
}

// Only the expressions in this transaction can explain a module. Listing
// tables and reading the generation do not install expressions.
type moduleUse struct {
	rules, limit, log, count, reject, counter bool
}

func (u moduleUse) needs(name string) bool {
	switch name {
	case "nf_tables", "nfnetlink", "libcrc32c":
		return true
	case "nf_tables_set": // sets are a module of their own on 4.18 kernels
		return u.rules
	case "nft_counter": // built in on newer kernels
		return u.counter
	case "nft_ct", "nf_conntrack", "nf_defrag_ipv4", "nf_defrag_ipv6":
		return u.rules
	case "nft_limit":
		return u.limit
	case "nft_log", "nf_log_syslog", "nf_log_common", "nf_log_ipv4", "nf_log_ipv6":
		return u.log
	case "nft_connlimit", "nf_conncount":
		return u.count
	case "nft_reject", "nft_reject_inet", "nf_reject_ipv4", "nf_reject_ipv6":
		return u.reject
	}
	return false
}

func currentEvidence(dir string) moduleEvidence {
	var saved moduleEvidence
	boot := moduleBoot()
	data, err := os.ReadFile(filepath.Join(dir, ownModulesFile)) // #nosec G304 -- fixed file in the firewall state directory
	if boot == "" || err != nil || json.Unmarshal(data, &saved) != nil || saved.Boot != boot || saved.Inodes == nil {
		return moduleEvidence{Boot: boot, Inodes: make(map[string]uint64)}
	}
	all := moduleUse{rules: true, limit: true, log: true, count: true, reject: true, counter: true}
	for name, ino := range saved.Inodes {
		if !all.needs(name) || ino == 0 || moduleInode(name) != ino {
			delete(saved.Inodes, name)
		}
	}
	return saved
}

// OwnModules returns only the still-loaded instances observed during
// installation of CSM's own rules.
func OwnModules(statePath string) map[string]bool {
	if statePath == "" {
		return nil
	}
	own := make(map[string]bool)
	for name := range currentEvidence(filepath.Join(statePath, "firewall")).Inodes {
		own[name] = true
	}
	return own
}

func loadedModules() map[string]bool {
	data, err := os.ReadFile(procModulesPath) // #nosec G304 -- fixed kernel table, replaced only by tests
	if err != nil {
		return nil
	}
	names := make(map[string]bool)
	for _, line := range strings.Split(string(data), "\n") {
		if fields := strings.Fields(line); len(fields) > 0 {
			names[fields[0]] = true
		}
	}
	return names
}

func (u moduleUse) added(before map[string]bool) map[string]uint64 {
	if before == nil {
		return nil
	}
	added := make(map[string]uint64)
	for mod := range loadedModules() {
		if !before[mod] && u.needs(mod) {
			if ino := moduleInode(mod); ino != 0 {
				added[mod] = ino
			}
		}
	}
	return added
}

func (u moduleUse) record(dir string, before map[string]bool) {
	saveModuleEvidence(dir, u.added(before))
}

func saveModuleEvidence(dir string, added map[string]uint64) {
	if len(added) == 0 || dir == "" {
		return
	}
	saved := currentEvidence(dir)
	if saved.Boot == "" {
		return
	}
	maps.Copy(saved.Inodes, added)
	if err := atomicio.AtomicWriteJSON(filepath.Join(dir, ownModulesFile), 0o600, saved); err != nil {
		fmt.Fprintf(os.Stderr, "firewall: recording kernel modules: %v\n", err)
	}
}
