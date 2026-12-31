package config

import (
	"strings"
	"testing"
)

func TestValidateWarnsAboutPreviewedHostActions(t *testing.T) {
	warning := func(yaml string) string {
		t.Helper()
		cfg, err := LoadBytes([]byte(yaml))
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range Validate(cfg) {
			if r.Field == "auto_response.dry_run" {
				if r.Level != "warn" {
					t.Errorf("level = %q for %q, want warn so that old configs start", r.Level, yaml)
				}
				return r.Message
			}
		}
		return ""
	}
	for _, key := range []string{"quarantine_files", "kill_processes", "clean_htaccess", "clean_database", "enforce_permissions", "fix_wp_cron"} {
		on := "auto_response:\n  enabled: true\n  " + key + ": true\n"
		for _, held := range []string{on, on + "  dry_run: true\n"} {
			if got := warning(held); !strings.Contains(got, key) {
				t.Errorf("warning for %q = %q, want it to name %s", held, got, key)
			}
		}
		for _, quiet := range []string{on + "  dry_run: false\n", "auto_response:\n  enabled: false\n  " + key + ": true\n"} {
			if got := warning(quiet); got != "" {
				t.Errorf("warning for %q = %q, want none", quiet, got)
			}
		}
	}
	const kill = "auto_response:\n  copy_fail_kill_process: true\n"
	if got := warning(kill); !strings.Contains(got, "copy_fail_kill_process") {
		t.Errorf("warning = %q, want copy_fail_kill_process, which needs no other switch", got)
	}
	if got := warning(kill + "  dry_run: false\n"); got != "" {
		t.Errorf("warning = %q for a live reaction", got)
	}
	if got := warning("auto_response:\n  enabled: true\n  block_ips: true\n"); got != "" {
		t.Errorf("warning = %q for blocks only", got)
	}
}
