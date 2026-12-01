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

// AFAlgLiveMonitorDisabled reports whether the configured AF_ALG listener
// has been turned off. Auto can still use the audit listener.
func (cfg *Config) AFAlgLiveMonitorDisabled() bool {
	switch strings.ToLower(strings.TrimSpace(cfg.Detection.AFAlgBackend)) {
	case "none":
		return true
	case "bpf":
		return !cfg.KernelMitigationsEnabled()
	}
	return false
}

// KernelMitigationSetting returns the normalized setting for one entry: ""
// when absent, and auto for a value CSM does not know.
func (cfg *Config) KernelMitigationSetting(id string) string {
	v, ok := cfg.KernelMitigations.Entries[id]
	if !ok {
		return ""
	}
	setting := normalizedKernelMitigationValue(v)
	if !kernelMitigationValues[setting] {
		return "auto"
	}
	return setting
}

func normalizedKernelMitigationValue(raw any) string {
	value, _ := raw.(string)
	return strings.ToLower(strings.TrimSpace(value))
}

func kernelMitigationIDs(cfg *Config) []string {
	ids := make([]string, 0, len(cfg.KernelMitigations.Entries))
	for id := range cfg.KernelMitigations.Entries {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// KernelMitigationWarnings lists ignored settings. A release that drops an
// entry must still start on a host whose configuration names it.
func (cfg *Config) KernelMitigationWarnings() []ValidationResult {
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
		raw := normalizedKernelMitigationValue(cfg.KernelMitigations.Entries[id])
		if !kernelMitigationValues[raw] {
			out = append(out, ValidationResult{"warn", field, "expected one of auto, block, detect or off; using auto"})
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
