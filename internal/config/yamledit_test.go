package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func readFixture(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "csm_fixture.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestYAMLEditReplacesScalarAndPreservesUntouchedBytes(t *testing.T) {
	in := readFixture(t)
	out, err := YAMLEdit(in, []YAMLChange{
		{Path: []string{"thresholds", "mail_queue_warn"}, Value: 750},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "mail_queue_warn: 750") {
		t.Errorf("scalar not replaced: %s", out)
	}
	if !strings.Contains(string(out), "# Raise this if scanner starts hitting it under load") {
		t.Errorf("comment adjacent to edited scalar was lost")
	}
	if !strings.Contains(string(out), "# Operator set this to ops@ after the 2026-03 incident") {
		t.Errorf("comment in unrelated section was lost")
	}
	untouchedBlock := "alerts:\n  email:\n    enabled: true\n    # Operator set this to ops@ after the 2026-03 incident\n    to:\n      - ops@example.com\n    from: csm@example.com\n  max_per_hour: 30\n"
	if !strings.Contains(string(out), untouchedBlock) {
		t.Errorf("untouched block drifted:\n%s", out)
	}
}

func TestYAMLEditReplacesListValue(t *testing.T) {
	in := readFixture(t)
	out, err := YAMLEdit(in, []YAMLChange{
		{Path: []string{"alerts", "email", "to"}, Value: []string{"sec@example.com", "oncall@example.com"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var decoded Config
	if err := yaml.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("output does not decode: %v", err)
	}
	want := []string{"sec@example.com", "oncall@example.com"}
	if !reflect.DeepEqual(decoded.Alerts.Email.To, want) {
		t.Errorf("To = %v, want %v", decoded.Alerts.Email.To, want)
	}
	if !strings.Contains(string(out), "# Operator set this to ops@ after the 2026-03 incident") {
		t.Errorf("adjacent comment lost after list replace: %s", out)
	}
	untouchedEnvelope := "alerts:\n  email:\n    enabled: true\n    # Operator set this to ops@ after the 2026-03 incident\n    to:\n"
	if !strings.Contains(string(out), untouchedEnvelope) {
		t.Errorf("comment and key-prefix bytes drifted: %s", out)
	}
}

// Regression: an existing empty flow-style list (`foo: []`) must be
// replaceable with a multi-element list. Before the fix, buildReplaceEdit
// forced inline rendering and failed with "cannot be rendered inline" —
// breaking any multi-select field whose default is an empty slice.
func TestYAMLEditReplacesEmptyFlowListWithMultiElementBlock(t *testing.T) {
	in := []byte("alerts:\n  email:\n    disabled_checks: []\n")
	out, err := YAMLEdit(in, []YAMLChange{
		{Path: []string{"alerts", "email", "disabled_checks"}, Value: []string{"webshell", "perf_memory"}},
	})
	if err != nil {
		t.Fatalf("YAMLEdit: %v", err)
	}
	var wrapper struct {
		Alerts struct {
			Email struct {
				DisabledChecks []string `yaml:"disabled_checks"`
			} `yaml:"email"`
		} `yaml:"alerts"`
	}
	if err := yaml.Unmarshal(out, &wrapper); err != nil {
		t.Fatalf("output does not decode: %v", err)
	}
	got := wrapper.Alerts.Email.DisabledChecks
	want := []string{"webshell", "perf_memory"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("DisabledChecks = %v, want %v", got, want)
	}
	if !strings.Contains(string(out), "- webshell") || !strings.Contains(string(out), "- perf_memory") {
		t.Errorf("expected block list in output, got:\n%s", out)
	}
}

// The block-fallback path must preserve a trailing `#` comment on the
// replaced line. Prior to the fix the whole line — comment and all — was
// replaced, silently losing operator annotations.
func TestYAMLEditBlockFallbackPreservesTrailingComment(t *testing.T) {
	in := []byte("alerts:\n  email:\n    disabled_checks: []  # operator note: do not enable\n")
	out, err := YAMLEdit(in, []YAMLChange{
		{Path: []string{"alerts", "email", "disabled_checks"}, Value: []string{"webshell", "perf_memory"}},
	})
	if err != nil {
		t.Fatalf("YAMLEdit: %v", err)
	}
	if !strings.Contains(string(out), "# operator note: do not enable") {
		t.Errorf("trailing comment lost:\n%s", out)
	}
	var wrapper struct {
		Alerts struct {
			Email struct {
				DisabledChecks []string `yaml:"disabled_checks"`
			} `yaml:"email"`
		} `yaml:"alerts"`
	}
	if err := yaml.Unmarshal(out, &wrapper); err != nil {
		t.Fatalf("output not valid YAML: %v\n%s", err, out)
	}
	want := []string{"webshell", "perf_memory"}
	if !reflect.DeepEqual(wrapper.Alerts.Email.DisabledChecks, want) {
		t.Errorf("DisabledChecks = %v, want %v", wrapper.Alerts.Email.DisabledChecks, want)
	}
}

func TestYAMLEditRoundTripsNewKey(t *testing.T) {
	in := readFixture(t)
	out, err := YAMLEdit(in, []YAMLChange{
		{Path: []string{"auto_response", "kill_processes"}, Value: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	var decoded Config
	if err := yaml.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("output does not decode: %v", err)
	}
	if !decoded.AutoResponse.KillProcesses {
		t.Errorf("new key not reflected in decoded config")
	}
}

func TestYAMLEditRoundTripsNewMapKey(t *testing.T) {
	in := []byte("hostname: example.com\n")
	out, err := YAMLEdit(in, []YAMLChange{
		{Path: []string{"php_shield"}, Value: map[string]interface{}{"enabled": true}},
	})
	if err != nil {
		t.Fatalf("YAMLEdit: %v", err)
	}
	var decoded struct {
		PHPShield struct {
			Enabled bool `yaml:"enabled"`
		} `yaml:"php_shield"`
	}
	if err := yaml.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("output does not decode: %v\n%s", err, out)
	}
	if !decoded.PHPShield.Enabled {
		t.Fatalf("php_shield.enabled = false, want true; output:\n%s", out)
	}
	if !strings.Contains(string(out), "php_shield:\n  enabled: true") {
		t.Fatalf("new map key was not rendered as a block:\n%s", out)
	}
}

func TestYAMLEditDecodesBackToIntendedConfig(t *testing.T) {
	in := readFixture(t)
	out, err := YAMLEdit(in, []YAMLChange{
		{Path: []string{"thresholds", "mail_queue_warn"}, Value: 999},
		{Path: []string{"auto_response", "block_ips"}, Value: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadBytes(out)
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if cfg.Thresholds.MailQueueWarn != 999 {
		t.Errorf("MailQueueWarn = %d", cfg.Thresholds.MailQueueWarn)
	}
	if cfg.AutoResponse.BlockIPs {
		t.Errorf("BlockIPs still true")
	}
}

func TestYAMLEditNullValueRoundTrip(t *testing.T) {
	in := []byte("performance:\n  enabled: true\n  php_process_warn_per_user: 20\n")
	out, err := YAMLEdit(in, []YAMLChange{
		{Path: []string{"performance", "enabled"}, Value: nil},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "enabled: true") {
		t.Errorf("enabled still true in output: %s", out)
	}
	var raw map[string]interface{}
	if uerr := yaml.Unmarshal(out, &raw); uerr != nil {
		t.Fatalf("raw yaml decode: %v", uerr)
	}
	performance, _ := raw["performance"].(map[string]interface{})
	if v, ok := performance["enabled"]; !ok || v != nil {
		t.Errorf("raw performance.enabled = %#v, want explicit null", v)
	}
	cfg, err := LoadBytes(out)
	if err != nil {
		t.Fatal(err)
	}
	// Performance.Enabled is a tri-state *bool with no default applied by LoadBytes;
	// null in YAML → nil in the struct so the UI can distinguish "unset" from "true".
	if cfg.Performance.Enabled != nil {
		t.Errorf("expected nil (unset) for explicit null, got %v", *cfg.Performance.Enabled)
	}
}

func TestYAMLEditRejectsDuplicatePath(t *testing.T) {
	in := readFixture(t)
	_, err := YAMLEdit(in, []YAMLChange{
		{Path: []string{"thresholds", "mail_queue_warn"}, Value: 10},
		{Path: []string{"thresholds", "mail_queue_warn"}, Value: 20},
	})
	if err == nil {
		t.Fatal("expected error for duplicate path, got nil")
	}
	if !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("error does not mention duplicate: %v", err)
	}
}

func FuzzYAMLEdit(f *testing.F) {
	seed, _ := os.ReadFile(filepath.Join("testdata", "csm_fixture.yaml"))
	f.Add(seed, "thresholds.mail_queue_warn", "500")
	f.Add(seed, "alerts.max_per_hour", "30")
	f.Add(seed, "geoip.account_id", "1")
	f.Add([]byte("a: [b, # c\n \"d]\"] # e\nf:\n- g\n"), "a", "x")
	f.Add([]byte("a: &h |2+ # c\n   b\n\nf: {k: 'it''s', l: {}} # e\n"), "f.l.m", "x")
	f.Add([]byte("a: !t >-\n  b\nf: g\n  h\n"), "f", "x")
	f.Fuzz(func(t *testing.T, data []byte, path, value string) {
		if len(path) == 0 || len(path) > 128 {
			t.Skip()
		}
		parts := strings.Split(path, ".")
		for _, p := range parts {
			if p == "" {
				t.Skip()
			}
		}
		out, err := YAMLEdit(data, []YAMLChange{{Path: parts, Value: value}})
		if err != nil {
			return
		}
		var check yaml.Node
		if err := yaml.Unmarshal(out, &check); err != nil {
			t.Errorf("output does not re-parse: %v", err)
		}
	})
}
