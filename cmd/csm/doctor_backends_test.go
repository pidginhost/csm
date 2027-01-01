package main

import (
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

func TestDoctorReportsLiveBackends(t *testing.T) {
	wire := `{"snapshot":{"started_at":"2026-09-09T12:00:00Z","store_healthy":true,"watchers":{"fanotify":true},"backends":{"placement":"none","sensitive_files":"bpf"}}}`
	report := buildDoctorReport(func() (*config.Config, error) { return validDoctorConfig(), nil }, func() ([]byte, error) { return []byte(wire), nil }, integrityOK)
	checks := map[string]DoctorCheck{}
	for _, c := range report.Checks {
		checks[c.Name] = c
	}
	bpfCheck, ok := checks["backend: sensitive_files"]
	if !ok || bpfCheck.Status != "ok" || bpfCheck.Message != "bpf" {
		t.Errorf("bpf backend check %+v, found %v", bpfCheck, ok)
	}
	none, ok := checks["backend: placement"]
	if !ok || none.Status != "warn" || !strings.Contains(none.Fix, "detection.placement_backend") {
		t.Errorf("none backend check %+v, found %v; want a warning naming the key", none, ok)
	}
	if report.OverallStatus == "fail" {
		t.Errorf("a monitor without a live backend must not fail doctor: %+v", report.Checks)
	}
}

// A monitor that runs but leaves a watch root out must not read as healthy.
func TestDoctorWarnsOnUncoveredWatchRoots(t *testing.T) {
	wire := `{"snapshot":{"started_at":"2026-09-09T12:00:00Z","store_healthy":true,"watchers":{"fanotify":true},"backends":{"placement":"bpf","sensitive_files":"bpf"},"backends_uncovered":{"placement":["/home","/srv/a\nb"]}}}`
	report := buildDoctorReport(func() (*config.Config, error) { return validDoctorConfig(), nil }, func() ([]byte, error) { return []byte(wire), nil }, integrityOK)
	checks := map[string]DoctorCheck{}
	for _, c := range report.Checks {
		checks[c.Name] = c
	}
	c := checks["backend: placement"]
	if c.Status != "warn" || !strings.HasPrefix(c.Message, "bpf, ") || !strings.Contains(c.Message, "/home") || !strings.Contains(c.Fix, "placement_unresolved_realtime") {
		t.Errorf("uncovered watch root check %+v, want a warning naming the backend, the root and the finding", c)
	}
	if strings.Contains(c.Message, "\n") {
		t.Errorf("a path broke the line: %q", c.Message)
	}
	if other := checks["backend: sensitive_files"]; other.Status != "ok" {
		t.Errorf("another monitor's check %+v, want ok", other)
	}
	many := backendDoctorChecks(validDoctorConfig(), map[string]string{"placement": "legacy"}, map[string][]string{"placement": {"/a", "/b", "/c", "/d", "/e", "/f", "/g"}})
	if got := many[0].Message; strings.Contains(got, "/f") || !strings.HasSuffix(got, ", 2 more") {
		t.Errorf("long list message %q, want five roots and a count", got)
	}
}

// An operator who turned a monitor off gets no warning for it.
func TestDoctorAcceptsBackendDisabledByConfig(t *testing.T) {
	wire := `{"snapshot":{"started_at":"2026-09-09T12:00:00Z","store_healthy":true,"watchers":{"fanotify":true},"backends":{"placement":"none","exec_monitor":"none"}}}`
	cfg := validDoctorConfig()
	cfg.Detection.PlacementBackend = " None "
	cfg.Detection.ExecMonitorBackend = "auto"
	report := buildDoctorReport(func() (*config.Config, error) { return cfg, nil }, func() ([]byte, error) { return []byte(wire), nil }, integrityOK)
	checks := map[string]DoctorCheck{}
	for _, c := range report.Checks {
		checks[c.Name] = c
	}
	if c := checks["backend: placement"]; c.Status != "ok" || c.Message != "disabled by config" {
		t.Errorf("deliberate none %+v, want ok disabled by config", c)
	}
	if c := checks["backend: exec_monitor"]; c.Status != "warn" {
		t.Errorf("none under auto %+v, want warn", c)
	}
}

func TestDoctorKernelMitigationChecks(t *testing.T) {
	wire := `{"snapshot":{"started_at":"2026-09-09T12:00:00Z","store_healthy":true,"watchers":{"fanotify":true},"backends":{},"kernel_mitigations":[{"id":"a","cves":["CVE-2026-0001"],"mode":"block","events":2},{"id":"b","cves":["CVE-2026-0002"],"mode":"off","reason":"livepatched by KernelCare","events":0},{"id":"c","cves":["CVE-2026-0003"],"mode":"detect","reason":"observe mode","events":0}]}}`
	report := buildDoctorReport(func() (*config.Config, error) { return validDoctorConfig(), nil }, func() ([]byte, error) { return []byte(wire), nil }, integrityOK)
	checks := map[string]DoctorCheck{}
	for _, c := range report.Checks {
		checks[c.Name] = c
	}
	if c, ok := checks["kernel mitigation: a"]; !ok || c.Status != "ok" || c.Message != "block" {
		t.Errorf("kernel mitigation a = %+v, found %v; want ok block", c, ok)
	}
	if c, ok := checks["kernel mitigation: b"]; !ok || c.Status != "ok" || c.Message != "off: livepatched by KernelCare" {
		t.Errorf("kernel mitigation b = %+v, found %v; want ok with the off reason", c, ok)
	}
	if c, ok := checks["kernel mitigation: c"]; !ok || c.Status != "ok" || c.Message != "detect: observe mode" {
		t.Errorf("kernel mitigation c = %+v, found %v; want the reason it only reports", c, ok)
	}
}

// A daemon from before kernel mitigations sends no list; doctor adds nothing.
func TestDoctorKernelMitigationChecksAbsentFromOldDaemon(t *testing.T) {
	wire := `{"snapshot":{"started_at":"2026-09-09T12:00:00Z","store_healthy":true,"watchers":{"fanotify":true},"backends":{}}}`
	report := buildDoctorReport(func() (*config.Config, error) { return validDoctorConfig(), nil }, func() ([]byte, error) { return []byte(wire), nil }, integrityOK)
	for _, c := range report.Checks {
		if strings.HasPrefix(c.Name, "kernel mitigation: ") {
			t.Fatalf("unexpected check from an old daemon: %+v", c)
		}
	}
}

func TestDoctorAFAlgWithCatalogDisabled(t *testing.T) {
	cfg := validDoctorConfig()
	off := false
	cfg.KernelMitigations.Enabled = &off
	for _, tc := range []struct{ choice, status string }{{" BPF ", "ok"}, {"auto", "warn"}, {"auditd", "warn"}} {
		cfg.Detection.AFAlgBackend = tc.choice
		checks := backendDoctorChecks(cfg, map[string]string{"af_alg": "none"}, nil)
		if len(checks) != 1 || checks[0].Status != tc.status {
			t.Errorf("backend %q: checks = %+v, want %s", tc.choice, checks, tc.status)
		}
	}
}

// A catalog entry that should run but failed to load warns: a verifier
// rejection on a production kernel must not read as healthy.
func TestDoctorKernelMitigationLoadFailureWarns(t *testing.T) {
	wire := `{"snapshot":{"started_at":"2026-09-09T12:00:00Z","store_healthy":true,"watchers":{"fanotify":true},"backends":{},"kernel_mitigations":[{"id":"z","cves":["CVE-2026-0004"],"mode":"off","reason":"load failed: verifier said no","failed":true,"events":0}]}}`
	report := buildDoctorReport(func() (*config.Config, error) { return validDoctorConfig(), nil }, func() ([]byte, error) { return []byte(wire), nil }, integrityOK)
	for _, c := range report.Checks {
		if c.Name != "kernel mitigation: z" {
			continue
		}
		if c.Status != "warn" || !strings.Contains(c.Message, "load failed") || c.Fix == "" {
			t.Fatalf("check = %+v, want a warning with a fix", c)
		}
		return
	}
	t.Fatal("no kernel mitigation check for z")
}
