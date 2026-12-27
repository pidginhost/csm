package config

import (
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestActiveRoundTrip(t *testing.T) {
	t.Cleanup(func() { SetActive(nil) })

	if Active() != nil {
		SetActive(nil)
	}

	cfg := &Config{Hostname: "probe"}
	SetActive(cfg)
	if got := Active(); got != cfg {
		t.Errorf("Active: got %p, want %p", got, cfg)
	}
	SetActive(nil)
	if got := Active(); got != nil {
		t.Errorf("Active after nil SetActive: got %+v, want nil", got)
	}
}

// Caches of verdicts reached under one config retire on any publication,
// including one that leaves the response settings alone.
func TestActiveGenerationChangesOnEveryPublication(t *testing.T) {
	t.Cleanup(func() { SetActive(nil) })
	cfg := &Config{Hostname: "a"}
	SetActive(cfg)
	first := ActiveGeneration()
	SetActive(cfg)
	if second := ActiveGeneration(); second == first {
		t.Fatalf("republication kept generation %d", first)
	}
}

// Each publication that changes auto_response or the mode gets a new
// response epoch, assigned with the config it describes. An unrelated
// change or the same settings again keep the epoch, and every step of a
// rapid live, dry-run, live sequence is a new one.
func TestSetActiveNumbersResponseEpochs(t *testing.T) {
	t.Cleanup(func() { SetActive(nil) })
	live := func(dryRun bool) *Config {
		cfg := &Config{Hostname: "a"}
		cfg.AutoResponse.DryRun = &dryRun
		return cfg
	}
	epoch := func(want *Config) uint64 {
		t.Helper()
		cfg, e := ActiveEpoch()
		if cfg != want || e == 0 {
			t.Fatalf("ActiveEpoch = %p, %d; want %p", cfg, e, want)
		}
		return e
	}
	first := live(false)
	SetActive(first)
	e1 := epoch(first)
	other := live(false)
	other.Hostname = "b"
	SetActive(other)
	if e := epoch(other); e != e1 {
		t.Fatalf("an unrelated change moved the epoch from %d to %d", e1, e)
	}
	same := live(false)
	SetActive(same)
	if e := epoch(same); e != e1 {
		t.Fatalf("the same settings moved the epoch from %d to %d", e1, e)
	}
	dry := live(true)
	SetActive(dry)
	e2 := epoch(dry)
	back := live(false)
	SetActive(back)
	e3 := epoch(back)
	if e1 >= e2 || e2 >= e3 {
		t.Fatalf("live, dry-run, live epochs = %d, %d, %d", e1, e2, e3)
	}
	observe := live(false)
	observe.Mode = ModeObserve
	SetActive(observe)
	if e := epoch(observe); e <= e3 {
		t.Fatalf("a mode change kept epoch %d", e)
	}
	SetActive(nil)
	if cfg, e := ActiveEpoch(); cfg != nil || e == 0 {
		t.Fatalf("after nil = %p, %d", cfg, e)
	}
}

func TestActiveIsConcurrentSafe(t *testing.T) {
	t.Cleanup(func() { SetActive(nil) })

	var wg sync.WaitGroup
	var torn atomic.Int32
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				cfg := &Config{Hostname: "w"}
				SetActive(cfg)
				// Every writer installs a whole config, so a reader sees
				// one of them: never nil, never half-built.
				if got := Active(); got == nil || got.Hostname != "w" {
					torn.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if n := torn.Load(); n != 0 {
		t.Fatalf("%d reads saw no config or a partial one", n)
	}
}

func TestDiffNoChange(t *testing.T) {
	a := &Config{Hostname: "h1"}
	b := &Config{Hostname: "h1"}
	if got := Diff(a, b); len(got) != 0 {
		t.Errorf("empty diff expected, got %+v", got)
	}
}

func TestDiffRestartField(t *testing.T) {
	// Hostname is tagged hotreload:"restart" explicitly.
	a := &Config{Hostname: "h1"}
	b := &Config{Hostname: "h2"}
	changes := Diff(a, b)
	if len(changes) != 1 {
		t.Fatalf("want 1 change, got %+v", changes)
	}
	if changes[0].Field != "hostname" {
		t.Errorf("yaml name: got %q want hostname", changes[0].Field)
	}
	if changes[0].Tag != TagRestart {
		t.Errorf("tag: got %q want %q", changes[0].Tag, TagRestart)
	}
	if !RestartRequired(changes) {
		t.Error("RestartRequired should be true for a restart-tagged change")
	}
}

func TestDiffSafeField(t *testing.T) {
	// Thresholds is tagged hotreload:"safe". Changing a nested key
	// inside it bubbles up to the parent as a single safe change.
	a := &Config{}
	a.Thresholds.MailQueueWarn = 100
	b := &Config{}
	b.Thresholds.MailQueueWarn = 200

	changes := Diff(a, b)
	if len(changes) != 1 {
		t.Fatalf("want 1 change, got %+v", changes)
	}
	if changes[0].Field != "thresholds" {
		t.Errorf("field: got %q want thresholds", changes[0].Field)
	}
	if changes[0].Tag != TagSafe {
		t.Errorf("tag: got %q want %q", changes[0].Tag, TagSafe)
	}
	if RestartRequired(changes) {
		t.Error("RestartRequired should be false when only safe fields change")
	}
}

func TestDiffMailAuthRecoveryRequiresRestart(t *testing.T) {
	a := &Config{}
	b := &Config{}
	b.AutoResponse.MailAuthRecovery.RestartEnabled = true

	changes := Diff(a, b)
	if len(changes) != 1 {
		t.Fatalf("want 1 change, got %+v", changes)
	}
	if changes[0].Field != "auto_response.mail_auth_recovery" {
		t.Fatalf("field = %q, want auto_response.mail_auth_recovery", changes[0].Field)
	}
	if changes[0].Tag != TagRestart {
		t.Fatalf("tag = %q, want %q", changes[0].Tag, TagRestart)
	}
	if !RestartRequired(changes) {
		t.Fatal("mail auth recovery wiring is startup-only and must require restart")
	}
}

// TestBlockDigestChangeRequiresRestart pins the field-level override: the
// block_digest sub-struct is restart-required even though its Alerts parent
// is safe, because the collector and its ticker are built once at startup.
func TestBlockDigestChangeRequiresRestart(t *testing.T) {
	oldCfg := &Config{}
	newCfg := &Config{}
	newCfg.Alerts.BlockDigest.Enabled = true
	changes := Diff(oldCfg, newCfg)
	if !RestartRequired(changes) {
		t.Fatalf("block_digest change must require restart; changes=%+v", changes)
	}
}

// The daemon reads these keys once, when it starts the monitor they
// configure, so a reload must not report them as applied.
func TestStartupOnlyMonitorSettingsRequireRestart(t *testing.T) {
	for field, mutate := range map[string]func(*Config){
		"detection.af_alg_backend":                func(c *Config) { c.Detection.AFAlgBackend = "auditd" },
		"detection.connection_tracker_backend":    func(c *Config) { c.Detection.ConnectionTrackerBackend = "legacy" },
		"detection.connection_poll_interval":      func(c *Config) { c.Detection.ConnectionPollInterval = time.Minute },
		"detection.exec_monitor_backend":          func(c *Config) { c.Detection.ExecMonitorBackend = "legacy" },
		"detection.exec_monitor_poll_interval":    func(c *Config) { c.Detection.ExecMonitorPollInterval = time.Minute },
		"detection.sensitive_files_backend":       func(c *Config) { c.Detection.SensitiveFilesBackend = "legacy" },
		"detection.sensitive_files_poll_interval": func(c *Config) { c.Detection.SensitiveFilesPollInterval = time.Minute },
		"thresholds.dropper_detection":            func(c *Config) { c.Thresholds.DropperDetection = true },
		"thresholds.dropper_unlink_ttl_sec":       func(c *Config) { c.Thresholds.DropperUnlinkTTLSec = 60 },
	} {
		changed := &Config{}
		mutate(changed)
		want := []Change{{Field: field, Tag: TagRestart}}
		if got := Diff(&Config{}, changed); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: diff = %+v, want %+v", field, got, want)
		}
	}
}

// TestDiffAllSafeFieldsClassifiedSafe nails down which top-level
// fields are hot-reloadable today. If a future refactor accidentally
// drops a `hotreload:"safe"` tag, this test fails immediately rather
// than the field silently regressing to restart-required and
// operators discovering it only when their next SIGHUP throws a
// warning. Update the expected list when intentionally adding a new
// safe field.
func TestDiffAllSafeFieldsClassifiedSafe(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"thresholds", func(c *Config) { c.Thresholds.MailQueueWarn++ }},
		{"alerts", func(c *Config) { c.Alerts.MaxPerHour++ }},
		{"detection", func(c *Config) { c.Detection.DirectSMTPEgress.Enabled = true }},
		{"suppressions", func(c *Config) { c.Suppressions.TrustedCountries = append(c.Suppressions.TrustedCountries, "RO") }},
		{"auto_response", func(c *Config) { c.AutoResponse.NetBlockThreshold++ }},
		{"bpf_enforcement", func(c *Config) { c.BPFEnforcement.DirectSMTPEgress = true }},
		{"reputation", func(c *Config) { c.Reputation.Whitelist = append(c.Reputation.Whitelist, "10.0.0.1") }},
		{"email_protection", func(c *Config) { c.EmailProtection.RateWindowMin++ }},
		{"disabled_checks", func(c *Config) { c.DisabledChecks = append(c.DisabledChecks, "webshell") }},
		{"backup", func(c *Config) { c.Backup.Enabled = true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := &Config{}
			b := &Config{}
			tc.mutate(b)
			changes := Diff(a, b)
			if len(changes) != 1 {
				t.Fatalf("want 1 change, got %+v", changes)
			}
			if changes[0].Tag != TagSafe {
				t.Errorf("%s should be classified safe, got tag %q", tc.name, changes[0].Tag)
			}
			if RestartRequired(changes) {
				t.Errorf("%s should not require restart", tc.name)
			}
		})
	}
}

func TestHotReloadManifestMatchesConfiguredPolicy(t *testing.T) {
	got := map[string]ReloadPolicy{}
	for _, policy := range HotReloadManifest() {
		got[policy.Field] = policy
	}
	wantSafe := []string{
		"alerts",
		"thresholds",
		"detection",
		"suppressions",
		"auto_response",
		"bpf_enforcement",
		"reputation",
		"email_protection",
		"disabled_checks",
		"confd",
		"backup",
	}
	for _, field := range wantSafe {
		policy, ok := got[field]
		if !ok {
			t.Fatalf("safe field %q missing from manifest", field)
		}
		if policy.Tag != TagSafe || policy.RestartRequired {
			t.Errorf("manifest[%s] = %+v, want safe without restart", field, policy)
		}
	}

	wantRestart := []string{
		"hostname",
		"mode",
		"infra_ips",
		"state_path",
		"challenge",
		"php_shield",
		"signatures",
		"webui",
		"mcp",
		"email_av",
		"firewall",
		"geoip",
		"modsec_error_log",
		"modsec",
		"web_server",
		"account_roots",
		"performance",
		"cloudflare",
		"c2_blocklist",
		"backdoor_ports",
		"retention",
		"sentry",
		"debug",
		"mail_logs",
		"stalwart",
		"updates",
		"advisories",
		"incidents",
		"kernel_mitigations",
	}
	if len(got) != len(wantSafe)+len(wantRestart) {
		t.Fatalf("manifest field count = %d, want %d: %+v", len(got), len(wantSafe)+len(wantRestart), got)
	}
	for _, field := range wantRestart {
		policy, ok := got[field]
		if !ok {
			t.Fatalf("restart field %q missing from manifest", field)
		}
		if policy.Tag != TagRestart || !policy.RestartRequired {
			t.Errorf("manifest[%s] = %+v, want restart required", field, policy)
		}
	}
}

// TestDiffFieldTagOverridesParent covers the "field-level override"
// rule the recursive Diff honours: WebUI is tagged restart, but
// MetricsToken inside has an explicit `hotreload:"safe"` tag, so a
// change to MetricsToken alone is reported as safe (webui.metrics_token)
// and does NOT require a restart.
func TestDiffFieldTagOverridesParent(t *testing.T) {
	a := &Config{}
	a.WebUI.MetricsToken = "old"
	b := &Config{}
	b.WebUI.MetricsToken = "new"

	changes := Diff(a, b)
	if len(changes) != 1 {
		t.Fatalf("want 1 change, got %+v", changes)
	}
	if changes[0].Field != "webui.metrics_token" {
		t.Errorf("field path: got %q want webui.metrics_token", changes[0].Field)
	}
	if changes[0].Tag != TagSafe {
		t.Errorf("tag: got %q want %q (field-level safe must override parent restart)",
			changes[0].Tag, TagSafe)
	}
	if RestartRequired(changes) {
		t.Error("RestartRequired should be false when only a safe-tagged leaf changed")
	}
}

func TestDiffReputationReportRequiresRestart(t *testing.T) {
	a := &Config{}
	b := &Config{}
	b.Reputation.Report.Enabled = true

	changes := Diff(a, b)
	if len(changes) != 1 {
		t.Fatalf("want 1 change, got %+v", changes)
	}
	if changes[0].Field != "reputation.report" {
		t.Fatalf("field path = %q, want reputation.report", changes[0].Field)
	}
	if changes[0].Tag != TagRestart {
		t.Fatalf("tag = %q, want %q", changes[0].Tag, TagRestart)
	}
	if !RestartRequired(changes) {
		t.Fatal("reputation.report changes must require restart")
	}
}

func TestDiffReputationBotRangesRequiresRestart(t *testing.T) {
	a := &Config{}
	b := &Config{}
	b.Reputation.BotRanges.UpdateInterval = "12h"

	changes := Diff(a, b)
	if len(changes) != 1 {
		t.Fatalf("want 1 change, got %+v", changes)
	}
	if changes[0].Field != "reputation.bot_ranges" {
		t.Fatalf("field path = %q, want reputation.bot_ranges", changes[0].Field)
	}
	if changes[0].Tag != TagRestart {
		t.Fatalf("tag = %q, want %q", changes[0].Tag, TagRestart)
	}
	if !RestartRequired(changes) {
		t.Fatal("reputation.bot_ranges changes must require restart")
	}
}

// TestDiffFieldOverrideSplitsClassification covers the mixed case:
// an edit touches BOTH webui.metrics_token (safe) and webui.listen
// (inherits parent restart). The recursive Diff reports them as two
// separate Changes with different tags, and RestartRequired is true
// because one of them is not safe.
func TestDiffFieldOverrideSplitsClassification(t *testing.T) {
	a := &Config{}
	a.WebUI.Listen = "0.0.0.0:9443"
	a.WebUI.MetricsToken = "old"
	b := &Config{}
	b.WebUI.Listen = "0.0.0.0:9444"
	b.WebUI.MetricsToken = "new"

	changes := Diff(a, b)
	if len(changes) != 2 {
		t.Fatalf("want 2 changes (mixed classification), got %+v", changes)
	}
	byField := map[string]string{}
	for _, c := range changes {
		byField[c.Field] = c.Tag
	}
	if byField["webui.metrics_token"] != TagSafe {
		t.Errorf("webui.metrics_token tag: got %q want %q", byField["webui.metrics_token"], TagSafe)
	}
	if byField["webui.listen"] != TagRestart {
		t.Errorf("webui.listen tag: got %q want %q", byField["webui.listen"], TagRestart)
	}
	if !RestartRequired(changes) {
		t.Error("RestartRequired should be true when any change is not safe")
	}
}

func TestDiffMixedTouchesRestart(t *testing.T) {
	a := &Config{Hostname: "h1"}
	a.Thresholds.MailQueueWarn = 100
	b := &Config{Hostname: "h2"}
	b.Thresholds.MailQueueWarn = 200

	changes := Diff(a, b)
	if len(changes) != 2 {
		t.Fatalf("want 2 changes, got %+v", changes)
	}
	if !RestartRequired(changes) {
		t.Error("RestartRequired should be true when any change requires restart")
	}
}

func TestDiffNilReturnsNothing(t *testing.T) {
	if got := Diff(nil, &Config{}); got != nil {
		t.Errorf("nil old: got %+v", got)
	}
	if got := Diff(&Config{}, nil); got != nil {
		t.Errorf("nil new: got %+v", got)
	}
	if got := Diff(nil, nil); got != nil {
		t.Errorf("both nil: got %+v", got)
	}
}

// TestDiffLoadLoadIsEmpty is a regression guard for "daemon startup
// mutates d.cfg and reload Diff then reports a false-positive
// change". Two Load() calls on the identical file must produce
// configs that Diff classifies as noop. If a future change makes
// Load non-deterministic (e.g. injects a timestamp, randomises a
// slice, applies defaults differently), this test fails immediately.
//
// Caught 2026-04-19: the daemon merged top-level infra_ips into
// d.cfg.Firewall.InfraIPs at startFirewall, which made every SIGHUP
// reload classify as restart_required (firewall changed) even on
// an unedited file.
func TestDiffLoadLoadIsEmpty(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "csm.yaml")
	// Minimal-but-valid config so both loads succeed.
	body := []byte(`hostname: test.example.com
alerts:
  email:
    enabled: true
    to: ["ops@example.com"]
    from: "csm@example.com"
    smtp: "localhost:25"
firewall:
  enabled: true
infra_ips:
  - "10.0.0.0/8"
integrity:
  binary_hash: ""
  config_hash: ""
  immutable: false
`)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	a, err := Load(path)
	if err != nil {
		t.Fatalf("load a: %v", err)
	}
	b, err := Load(path)
	if err != nil {
		t.Fatalf("load b: %v", err)
	}

	if got := Diff(a, b); len(got) != 0 {
		t.Errorf("Load+Load Diff must be empty, got %+v", got)
	}
}

func TestDiffIgnoresConfigFile(t *testing.T) {
	// ConfigFile is the in-memory path of the loaded file and must
	// not register as a change between two reloads of the same
	// configuration.
	a := &Config{ConfigFile: "/opt/csm/csm.yaml"}
	b := &Config{ConfigFile: "/tmp/csm.yaml"}
	if got := Diff(a, b); len(got) != 0 {
		t.Errorf("ConfigFile change must be ignored: got %+v", got)
	}
}

// TestEveryTopLevelFieldIsTagged enforces the explicit-tag policy
// on Config. Any top-level field added in the future must carry a
// `hotreload:"safe"` or `hotreload:"restart"` struct tag, unless it
// is one of the two grandfathered internal fields
// (ConfigFile, Integrity) that Diff ignores.
//
// The default for untagged fields in Diff is restart-required, so a
// new field would still be treated correctly at runtime -- but
// relying on the default means "I thought this field hot-reloaded"
// versus "it never could" arguments can happen at incident time.
// The explicit tag closes that conversation.
func TestEveryTopLevelFieldIsTagged(t *testing.T) {
	t.Parallel()

	typ := reflect.TypeOf(Config{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if !f.IsExported() {
			continue
		}
		switch f.Name {
		case "ConfigFile", "Integrity", "RemovedKeys":
			continue
		}
		tag := f.Tag.Get("hotreload")
		switch tag {
		case TagSafe, TagRestart:
			// explicit classification, good
		case "":
			t.Errorf("Config.%s has no hotreload tag -- add `hotreload:%q` or `hotreload:%q`",
				f.Name, TagSafe, TagRestart)
		default:
			t.Errorf("Config.%s has unknown hotreload tag %q -- expected %q or %q",
				f.Name, tag, TagSafe, TagRestart)
		}
	}
}

func TestDiffIgnoresIntegrity(t *testing.T) {
	// Integrity is daemon-managed; every successful reload re-signs
	// integrity.config_hash, so it always differs between consecutive
	// reloads. Treating it as a diff would reject every reload.
	a := &Config{}
	a.Integrity.ConfigHash = "sha256:old"
	b := &Config{}
	b.Integrity.ConfigHash = "sha256:new"
	if got := Diff(a, b); len(got) != 0 {
		t.Errorf("Integrity change must be ignored: got %+v", got)
	}
}
