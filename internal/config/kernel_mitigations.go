package config

import (
	"fmt"
	"sort"
	"strings"

	"github.com/pidginhost/csm/internal/kmitigation/catalog"
)

// kernelMitigationOwner reports whether id names a catalog entry, and the
// config key that governs it ("" for an entry kernel_mitigations governs).
var kernelMitigationOwner = func(id string) (string, bool) {
	e, ok := catalog.Lookup(id)
	return e.Owner, ok
}

var kernelMitigationValues = map[string]bool{"auto": true, "block": true, "detect": true, "off": true}

// KernelMitigationsEnabled reports whether catalog programs may load at all.
func (cfg *Config) KernelMitigationsEnabled() bool {
	return cfg.KernelMitigations.Enabled == nil || *cfg.KernelMitigations.Enabled
}

// KernelMitigationSetting returns the normalized setting for one entry: ""
// when absent, and auto for a value CSM does not know.
func (cfg *Config) KernelMitigationSetting(id string) string {
	v, ok := cfg.KernelMitigations.Entries[id]
	if !ok {
		return ""
	}
	v = strings.ToLower(strings.TrimSpace(v))
	if !kernelMitigationValues[v] {
		return "auto"
	}
	return v
}

func kernelMitigationIDs(cfg *Config) []string {
	ids := make([]string, 0, len(cfg.KernelMitigations.Entries))
	for id := range cfg.KernelMitigations.Entries {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// validateKernelMitigations only warns: a release that drops or renames an
// entry must not stop a host whose config still names it.
func validateKernelMitigations(cfg *Config) []ValidationResult {
	var out []ValidationResult
	for _, id := range kernelMitigationIDs(cfg) {
		field := "kernel_mitigations.entries." + id
		owner, known := kernelMitigationOwner(id)
		switch {
		case !known:
			out = append(out, ValidationResult{"warn", field, "unknown kernel mitigation entry; ignored"})
			continue
		case owner != "":
			out = append(out, ValidationResult{"warn", field, fmt.Sprintf("this entry is governed by %s; the setting is ignored", owner)})
			continue
		}
		raw := strings.ToLower(strings.TrimSpace(cfg.KernelMitigations.Entries[id]))
		if !kernelMitigationValues[raw] {
			out = append(out, ValidationResult{"warn", field, fmt.Sprintf("%q is not one of auto, block, detect or off; using auto", cfg.KernelMitigations.Entries[id])})
		}
	}
	return out
}

// kernelMitigationBlockKeys lists the entries explicitly set to block that
// kernel_mitigations governs, for the observe-mode conflict check.
func kernelMitigationBlockKeys(cfg *Config) []string {
	var keys []string
	for _, id := range kernelMitigationIDs(cfg) {
		if owner, known := kernelMitigationOwner(id); !known || owner != "" {
			continue
		}
		if cfg.KernelMitigationSetting(id) == "block" {
			keys = append(keys, "kernel_mitigations.entries."+id)
		}
	}
	return keys
}
