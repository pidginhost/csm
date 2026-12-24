package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// yaml.v3 measures alias expansion against the work done by one decoder.
// Empty merge sources exercise the limit without changing any settings.
func TestDefaultsAliasAccounting(t *testing.T) {
	t.Run("large section in a larger document", func(t *testing.T) {
		body := `alerts: {}
integrity: {}
challenge: {}
web_server: {}
backup: {}
<<: {thresholds: &limits {smtp_probe_threshold: 0, <<: [` + strings.Repeat("{},", 1050) + `]}}
thresholds: *limits
`
		cfg, err := LoadBytes([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.Thresholds.SMTPProbeThreshold; got != 0 {
			t.Errorf("aliased smtp_probe_threshold = %d, want 0", got)
		}
	})

	t.Run("expansion across sections", func(t *testing.T) {
		sources := strings.Repeat("{},", 600)
		body := `webui: {enabled: false, session_lifetime: 24h, session_idle_timeout: 1h}
<<:
  thresholds: &limits {<<: [` + sources + `]}
  firewall: &policy {<<: [` + sources + `]}
thresholds: *limits
firewall: *policy
`
		if _, err := LoadBytes([]byte(body)); err == nil || !strings.Contains(err.Error(), "excessive aliasing") {
			t.Fatalf("want excessive aliasing error, got %v", err)
		}
	})
}

// yaml.v3 decodes the contents of a mapping even if it carries a null tag.
func TestDefaultsNullTaggedAntispamMappings(t *testing.T) {
	t.Run("feed names still require strings", func(t *testing.T) {
		_, err := loadAntispam(t, "    feeds: !!null {enabled: [false]}\n")
		if err == nil || !strings.Contains(err.Error(), "feeds.enabled must contain only strings") {
			t.Fatalf("want feed type error, got %v", err)
		}
	})
	t.Run("null learning keeps the default reporter", func(t *testing.T) {
		cfg, err := loadAntispam(t, "    enabled: true\n    learning: !!null {enabled: true, reporter: ''}\n")
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.EmailProtection.Antispam.Learning.Reporter; got != "domain" {
			t.Errorf("reporter = %q, want domain", got)
		}
	})
}

func TestDefaultsAfterFragmentOverrides(t *testing.T) {
	main := `thresholds: {smtp_probe_threshold: 9, rolling_coverage: true}
firewall: {tcp_in: [80], deny_temp_ip_limit: 10}
email_protection: {antispam: {dry_run: false}}
`
	fragment := `thresholds:
  <<: {smtp_probe_threshold: &unset null, rolling_coverage: false}
firewall: {tcp_in: [], deny_temp_ip_limit: -1}
email_protection: {antispam: {dry_run: *unset}}
`
	dir := t.TempDir()
	must(t, os.WriteFile(filepath.Join(dir, "10-overrides.yaml"), []byte(fragment), 0o600))
	cfg, err := LoadBytesWithDir([]byte(main), dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Thresholds.SMTPProbeThreshold != 0 || cfg.Thresholds.RollingCoverage || !cfg.EmailProtection.Antispam.DryRun {
		t.Errorf("probe = %d, rolling = %t, dry run = %t, want 0, false, true",
			cfg.Thresholds.SMTPProbeThreshold, cfg.Thresholds.RollingCoverage, cfg.EmailProtection.Antispam.DryRun)
	}
	if !slices.Equal(cfg.Firewall.TCPIn, []int{80}) || cfg.Firewall.DenyTempIPLimit != 0 {
		t.Errorf("tcp_in = %v, temporary limit = %d, want [80], 0", cfg.Firewall.TCPIn, cfg.Firewall.DenyTempIPLimit)
	}
	if !slices.ContainsFunc(Validate(cfg), func(r ValidationResult) bool {
		return r.Field == "firewall.deny_temp_ip_limit" && r.Level == "warn"
	}) {
		t.Error("missing warning for negative temporary limit")
	}
}
