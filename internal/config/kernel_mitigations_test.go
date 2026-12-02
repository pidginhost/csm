package config

import (
	"strings"
	"testing"
)

const (
	ownedEntryID       = "cve-2026-0001-owned"
	testUnownedEntryID = "cve-2026-0002-unowned"
)

// withTestKernelMitigationCatalog swaps the catalog lookup for one owned and
// one unowned entry.
func withTestKernelMitigationCatalog(t *testing.T) {
	t.Helper()
	orig := kernelMitigationOwner
	kernelMitigationOwner = func(id string) (string, bool) {
		switch id {
		case ownedEntryID:
			return "detection.af_alg_backend", true
		case testUnownedEntryID:
			return "", true
		}
		return "", false
	}
	t.Cleanup(func() { kernelMitigationOwner = orig })
}

func TestKernelMitigationsDefaults(t *testing.T) {
	cfg := &Config{}
	if !cfg.KernelMitigationsEnabled() {
		t.Fatal("absent section must leave kernel mitigations enabled")
	}
	if got := cfg.KernelMitigationSetting("any"); got != "" {
		t.Fatalf("absent entry setting = %q, want empty", got)
	}
	off := false
	cfg.KernelMitigations.Enabled = &off
	if cfg.KernelMitigationsEnabled() {
		t.Fatal("enabled: false must disable kernel mitigations")
	}
}

func TestKernelMitigationSettingNormalizes(t *testing.T) {
	cfg := &Config{}
	cfg.KernelMitigations.Entries = map[string]any{"a": " Block ", "b": "detect", "c": "OFF", "d": "auto", "e": "bogus"}
	for id, want := range map[string]string{"a": "block", "b": "detect", "c": "off", "d": "auto", "e": "auto"} {
		if got := cfg.KernelMitigationSetting(id); got != want {
			t.Errorf("setting %s = %q, want %q", id, got, want)
		}
	}
}

func kernelMitigationResults(cfg *Config) []ValidationResult {
	var out []ValidationResult
	for _, r := range Validate(cfg) {
		if strings.HasPrefix(r.Field, "kernel_mitigations") {
			out = append(out, r)
		}
	}
	return out
}

func TestValidateKernelMitigationsWarnsOnly(t *testing.T) {
	withTestKernelMitigationCatalog(t)
	cfg := &Config{Hostname: "host.example.com"}
	cfg.KernelMitigations.Entries = map[string]any{
		"cve-2026-0000-unknown": "block",
		ownedEntryID:            "detect",
	}
	results := kernelMitigationResults(cfg)
	if len(results) != 2 {
		t.Fatalf("results = %+v, want two warnings", results)
	}
	for _, r := range results {
		if r.Level != "warn" {
			t.Errorf("%s level = %s, want warn", r.Field, r.Level)
		}
	}
	if results[0].Field != "kernel_mitigations.entries.cve-2026-0000-unknown" || !strings.Contains(results[0].Message, "unknown") {
		t.Errorf("unknown ID result = %+v", results[0])
	}
	if results[1].Field != "kernel_mitigations.entries."+ownedEntryID || !strings.Contains(results[1].Message, "detection.af_alg_backend") {
		t.Errorf("owned ID result = %+v, want it to name the owner key", results[1])
	}
}

func TestValidateKernelMitigationsBadValue(t *testing.T) {
	withTestKernelMitigationCatalog(t)
	cfg := &Config{Hostname: "host.example.com"}
	cfg.KernelMitigations.Entries = map[string]any{testUnownedEntryID: "sometimes"}
	results := kernelMitigationResults(cfg)
	found := false
	for _, r := range results {
		if r.Level == "error" {
			t.Fatalf("bad value must not be an error: %+v", r)
		}
		found = found || strings.Contains(r.Message, "auto, block, detect or off")
	}
	if !found {
		t.Fatalf("results = %+v, want a warning naming the accepted values", results)
	}
}

// Every entry set to block conflicts with observe mode, whatever this
// release's catalog knows about it. A rule that depended on the catalog would
// accept a config in one release and refuse it after an upgrade that ships
// or reassigns the entry.
func TestObserveConflictsExplicitKernelMitigationBlock(t *testing.T) {
	withTestKernelMitigationCatalog(t)
	cfg := &Config{Mode: ModeObserve}
	cfg.KernelMitigations.Entries = map[string]any{
		testUnownedEntryID: "Block",
		ownedEntryID:       "block",
		"cve-2026-0000-x":  "block",
		"cve-2026-0000-y":  []any{"block"}, // not a string: counts as auto
	}
	var keys []string
	for _, c := range observeConflicts(cfg) {
		keys = append(keys, c.key)
	}
	want := []string{ // sorted by ID
		"kernel_mitigations.entries.cve-2026-0000-x",
		"kernel_mitigations.entries." + ownedEntryID,
		"kernel_mitigations.entries." + testUnownedEntryID,
	}
	if strings.Join(keys, " ") != strings.Join(want, " ") {
		t.Fatalf("observe conflicts = %v, want %v", keys, want)
	}

	for _, v := range []string{"detect", "auto", "off"} {
		cfg.KernelMitigations.Entries = map[string]any{testUnownedEntryID: v}
		if c := observeConflicts(cfg); len(c) != 0 {
			t.Fatalf("observe + %s = %v, want no conflict", v, c)
		}
	}
}

func TestKernelMitigationOwnerUsesCatalog(t *testing.T) {
	owner, ok := kernelMitigationOwner("cve-2026-31431-af-alg-block")
	if !ok || owner != "detection.af_alg_backend" {
		t.Fatalf("catalog lookup = %q, %v", owner, ok)
	}
}

func TestKernelMitigationUnexplainedRootSetting(t *testing.T) {
	const field = "kernel_mitigations.entries.unexplained-root"
	for _, tc := range []struct {
		value    string
		warnings int
	}{{"detect", 0}, {"block", 0}, {"off", 0}, {"bogus", 1}} {
		t.Run(tc.value, func(t *testing.T) {
			cfg, err := LoadBytes([]byte("kernel_mitigations:\n  entries:\n    unexplained-root: " + tc.value + "\n"))
			if err != nil {
				t.Fatal(err)
			}
			results := kernelMitigationResults(cfg)
			if len(results) != tc.warnings {
				t.Fatalf("validation = %+v, want %d warnings", results, tc.warnings)
			}
			if tc.warnings == 1 && (results[0].Level != "warn" || results[0].Field != field || !strings.Contains(results[0].Message, "auto, block, detect or off")) {
				t.Fatalf("validation = %+v", results)
			}
		})
	}
}

func TestKernelMitigationLoadWarnsForUnknownValues(t *testing.T) {
	const id = "cve-2026-31431-af-alg-zerocopy"
	for _, value := range []string{"future-mode", "[block]", "{mode: block}", "null"} {
		t.Run(value, func(t *testing.T) {
			cfg, err := LoadBytes([]byte("mode: observe\nkernel_mitigations:\n  entries:\n    " + id + ": " + value + "\n"))
			if err != nil {
				t.Fatal(err)
			}
			results := kernelMitigationResults(cfg)
			if cfg.KernelMitigationSetting(id) != "auto" || len(results) != 1 || results[0].Level != "warn" || results[0].Field != "kernel_mitigations.entries."+id {
				t.Fatalf("setting = %q, validation = %+v", cfg.KernelMitigationSetting(id), results)
			}
		})
	}
}
