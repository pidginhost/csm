//go:build linux

package daemon

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/kmitigation"
	"github.com/pidginhost/csm/internal/kmitigation/catalog/afalgblock"
)

// withFakeBPFProbe swaps tryStartBPFLSMFn for the duration of a test. The
// coordinator's BPF path is otherwise gated behind the bpf build tag, so
// without the swap default-build tests cover only the stub branch.
func withFakeBPFProbe(t *testing.T, fn func(context.Context, chan<- alert.Finding, *config.Config) (AFAlgLiveMonitor, error)) {
	t.Helper()
	orig := tryStartBPFLSMFn
	tryStartBPFLSMFn = fn
	t.Cleanup(func() { tryStartBPFLSMFn = orig })
}

// TestStartAFAlgLiveMonitor_NoBackendOnHostWithoutAuditLog asserts the
// coordinator handles the "neither BPF nor auditd available" case without
// panicking. On default builds (no -tags bpf) and with the audit log
// missing — typical CI runner / dev laptop — the result must be nil.
func TestStartAFAlgLiveMonitor_NoBackendOnHostWithoutAuditLog(t *testing.T) {
	original := auditLogPath
	auditLogPath = "/nonexistent/audit.log"
	t.Cleanup(func() { auditLogPath = original })

	withFakeBPFProbe(t, func(_ context.Context, _ chan<- alert.Finding, _ *config.Config) (AFAlgLiveMonitor, error) {
		return nil, errors.New("kernel too old")
	})

	ch := make(chan alert.Finding, 1)
	got := StartAFAlgLiveMonitor(ch, &config.Config{}, kmitigation.Applicability{Applicable: true})
	if got != nil {
		t.Fatalf("expected nil monitor when no backend available, got mode=%s", got.Mode())
	}
	f := receiveBPFUnavailableFinding(t, ch)
	if f.Severity != alert.High {
		t.Errorf("Severity = %v, want High when no live AF_ALG fallback is active", f.Severity)
	}
	if !strings.Contains(f.Message, "no live fallback active") {
		t.Errorf("Message = %q, want no live fallback active", f.Message)
	}
}

// TestStartAFAlgLiveMonitor_FallsBackToAuditWhenBPFUnavailable asserts the
// audit listener is selected on default (no-bpf-tag) builds when an audit
// log file is present. The Run goroutine is not actually started here; the
// test only validates backend selection.
func TestStartAFAlgLiveMonitor_FallsBackToAuditWhenBPFUnavailable(t *testing.T) {
	original := auditLogPath
	t.Cleanup(func() { auditLogPath = original })

	tmp := t.TempDir() + "/audit.log"
	auditLogPath = tmp
	if err := os.WriteFile(tmp, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	withFakeBPFProbe(t, func(_ context.Context, _ chan<- alert.Finding, _ *config.Config) (AFAlgLiveMonitor, error) {
		return nil, errors.New("BPF support not compiled in")
	})

	got := StartAFAlgLiveMonitor(make(chan alert.Finding, 1), &config.Config{}, kmitigation.Applicability{Applicable: true})
	if got == nil {
		t.Fatal("expected audit-tail backend, got nil")
	}
	if got.Mode() != "auditd-tail" {
		t.Fatalf("expected auditd-tail, got %s", got.Mode())
	}
	if got.EventCount() != 0 {
		t.Fatalf("fresh listener should have zero events, got %d", got.EventCount())
	}
	// Drive Run briefly to make sure it shuts down on ctx cancel without
	// hanging the test goroutine.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got.Run(ctx)
}

// TestStartAFAlgLiveMonitor_ProbeFailFallsBackToAudit asserts the
// coordinator's "BPF probe attempted but failed" path lands on the audit
// listener rather than nil. Catches regressions where probe-error
// propagation accidentally short-circuits past the fallback.
func TestStartAFAlgLiveMonitor_ProbeFailFallsBackToAudit(t *testing.T) {
	original := auditLogPath
	t.Cleanup(func() { auditLogPath = original })
	tmp := t.TempDir() + "/audit.log"
	auditLogPath = tmp
	if err := os.WriteFile(tmp, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	withFakeBPFProbe(t, func(_ context.Context, _ chan<- alert.Finding, _ *config.Config) (AFAlgLiveMonitor, error) {
		return nil, errors.New("synthetic kernel-too-old")
	})

	ch := make(chan alert.Finding, 1)
	got := StartAFAlgLiveMonitor(ch, &config.Config{}, kmitigation.Applicability{Applicable: true})
	if got == nil {
		t.Fatal("expected audit fallback after BPF probe failure, got nil")
	}
	if got.Mode() != "auditd-tail" {
		t.Fatalf("expected auditd-tail after probe failure, got %s", got.Mode())
	}
	f := receiveBPFUnavailableFinding(t, ch)
	if f.Severity != alert.Warning {
		t.Errorf("Severity = %v, want Warning with audit fallback active", f.Severity)
	}
	if !strings.Contains(f.Message, "running on auditd-tail fallback") {
		t.Errorf("Message = %q, want auditd-tail fallback", f.Message)
	}
}

// TestStartAFAlgLiveMonitor_ConfigForceAuditdSkipsBPF documents the
// kill-switch contract: af_alg_backend=auditd must NOT call into the BPF
// probe even if the bpf tag is compiled in. That keeps a misbehaving BPF
// build recoverable through csm.yaml + restart, with no rebuild needed.
func TestStartAFAlgLiveMonitor_ConfigForceAuditdSkipsBPF(t *testing.T) {
	original := auditLogPath
	t.Cleanup(func() { auditLogPath = original })
	tmp := t.TempDir() + "/audit.log"
	auditLogPath = tmp
	if err := os.WriteFile(tmp, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	probeCalled := false
	withFakeBPFProbe(t, func(_ context.Context, _ chan<- alert.Finding, _ *config.Config) (AFAlgLiveMonitor, error) {
		probeCalled = true
		return nil, nil
	})

	cfg := &config.Config{}
	cfg.Detection.AFAlgBackend = AFAlgBackendAuditd

	got := StartAFAlgLiveMonitor(make(chan alert.Finding, 1), cfg, kmitigation.Applicability{Applicable: true})
	if got == nil {
		t.Fatal("expected audit backend with config override, got nil")
	}
	if got.Mode() != "auditd-tail" {
		t.Fatalf("expected auditd-tail under forced override, got %s", got.Mode())
	}
	if probeCalled {
		t.Fatal("BPF probe must not run when af_alg_backend=auditd")
	}
}

// TestStartAFAlgLiveMonitor_ConfigNoneDisablesEverything covers the
// off-switch: with none, neither BPF nor audit comes up, the coordinator
// returns nil, and the periodic critical-tier check is the only line of
// AF_ALG defense (documented behaviour).
func TestStartAFAlgLiveMonitor_ConfigNoneDisablesEverything(t *testing.T) {
	probeCalled := false
	withFakeBPFProbe(t, func(_ context.Context, _ chan<- alert.Finding, _ *config.Config) (AFAlgLiveMonitor, error) {
		probeCalled = true
		return nil, nil
	})

	cfg := &config.Config{}
	cfg.Detection.AFAlgBackend = AFAlgBackendNone

	got := StartAFAlgLiveMonitor(make(chan alert.Finding, 1), cfg, kmitigation.Applicability{Applicable: true})
	if got != nil {
		t.Fatalf("expected nil monitor under none, got mode=%s", got.Mode())
	}
	if probeCalled {
		t.Fatal("BPF probe must not run when af_alg_backend=none")
	}
}

// TestStartAFAlgLiveMonitor_ConfigBPFNoFallbackWhenUnavailable enforces
// the strict BPF mode: if BPF fails for any reason, no audit fallback —
// the operator asked for kernel-side blocking and we don't silently
// downgrade. The periodic check still runs.
func TestStartAFAlgLiveMonitor_ConfigBPFNoFallbackWhenUnavailable(t *testing.T) {
	original := auditLogPath
	t.Cleanup(func() { auditLogPath = original })
	tmp := t.TempDir() + "/audit.log"
	auditLogPath = tmp
	if err := os.WriteFile(tmp, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	withFakeBPFProbe(t, func(_ context.Context, _ chan<- alert.Finding, _ *config.Config) (AFAlgLiveMonitor, error) {
		return nil, errors.New("kernel too old")
	})

	cfg := &config.Config{}
	cfg.Detection.AFAlgBackend = AFAlgBackendBPF

	ch := make(chan alert.Finding, 1)
	got := StartAFAlgLiveMonitor(ch, cfg, kmitigation.Applicability{Applicable: true})
	if got != nil {
		t.Fatalf("expected nil under strict bpf mode when BPF unavailable, got mode=%s", got.Mode())
	}
	f := receiveBPFUnavailableFinding(t, ch)
	if f.Severity != alert.High {
		t.Errorf("Severity = %v, want High under strict bpf mode", f.Severity)
	}
	if !strings.Contains(f.Message, "no live fallback active") {
		t.Errorf("Message = %q, want no live fallback active", f.Message)
	}
}

func receiveBPFUnavailableFinding(t *testing.T, ch <-chan alert.Finding) alert.Finding {
	t.Helper()
	select {
	case f := <-ch:
		if f.Check != "bpf_unavailable" {
			t.Fatalf("Check = %q, want bpf_unavailable", f.Check)
		}
		return f
	default:
		t.Fatal("expected bpf_unavailable finding")
		return alert.Finding{}
	}
}

func afAlgMitigationStatus(t *testing.T) kmitigation.Status {
	t.Helper()
	for _, st := range kmitigation.Statuses() {
		if st.ID == afalgblock.Entry.ID {
			return st
		}
	}
	t.Fatalf("no status recorded for %s", afalgblock.Entry.ID)
	return kmitigation.Status{}
}

func TestStartAFAlgLiveMonitor_RecordsMitigationStatus(t *testing.T) {
	original := auditLogPath
	t.Cleanup(func() { auditLogPath = original })
	tmp := t.TempDir() + "/audit.log"
	auditLogPath = tmp
	if err := os.WriteFile(tmp, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	withFakeBPFProbe(t, func(_ context.Context, _ chan<- alert.Finding, _ *config.Config) (AFAlgLiveMonitor, error) {
		return nil, errors.New("kernel too old")
	})

	cases := []struct {
		backend string
		want    kmitigation.Status
	}{
		{AFAlgBackendNone, kmitigation.Status{Mode: kmitigation.ModeOff, Reason: "disabled by detection.af_alg_backend"}},
		{AFAlgBackendAuditd, kmitigation.Status{Mode: kmitigation.ModeOff, Reason: "detection.af_alg_backend: auditd"}},
		{AFAlgBackendAuto, kmitigation.Status{Mode: kmitigation.ModeOff, Reason: "kernel too old"}},
		{AFAlgBackendBPF, kmitigation.Status{Mode: kmitigation.ModeOff, Reason: "kernel too old"}},
	}
	for _, tc := range cases {
		t.Run(tc.backend, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Detection.AFAlgBackend = tc.backend
			StartAFAlgLiveMonitor(make(chan alert.Finding, 4), cfg, kmitigation.Applicability{Applicable: true})
			got := afAlgMitigationStatus(t)
			if got.Mode != tc.want.Mode || got.Reason != tc.want.Reason || len(got.CVEs) != 1 || got.CVEs[0] != "CVE-2026-31431" {
				t.Fatalf("status = %+v, want mode %s reason %q", got, tc.want.Mode, tc.want.Reason)
			}
		})
	}
}

func TestAFAlgSkipsInapplicableHost(t *testing.T) {
	withFakeBPFProbe(t, func(context.Context, chan<- alert.Finding, *config.Config) (AFAlgLiveMonitor, error) {
		t.Fatal("BPF started on an inapplicable host")
		return nil, nil
	})
	for _, tc := range []struct{ backend, reason string }{
		{"auto", "livepatched by KernelCare"}, {"bpf", "livepatched by KernelCare"},
		{"auditd", "detection.af_alg_backend: auditd"}, {"none", "disabled by detection.af_alg_backend"},
	} {
		t.Run(tc.backend, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Detection.AFAlgBackend = tc.backend
			ch := make(chan alert.Finding, 1)
			app := kmitigation.Applicability{Reason: "livepatched by KernelCare"}
			if got := StartAFAlgLiveMonitor(ch, cfg, app); got != nil || len(ch) != 0 {
				t.Fatal("started monitor or emitted unavailable finding")
			}
			if st := afAlgMitigationStatus(t); st.Mode != kmitigation.ModeOff || st.Reason != tc.reason {
				t.Fatalf("status = %+v, want off with reason %q", st, tc.reason)
			}
		})
	}
}

// A host where the AF_ALG entry does not apply (livepatched, or a kernel
// without the aead interface) has no AF_ALG monitor to report, so doctor
// must not warn that it lacks a live backend.
func TestAFAlgInapplicableHostLeavesBackendUnset(t *testing.T) {
	prev := bpf.ActiveKind("af_alg")
	bpf.SetActive("af_alg", "")
	t.Cleanup(func() { bpf.SetActive("af_alg", prev) })

	StartAFAlgLiveMonitor(make(chan alert.Finding, 1), &config.Config{}, kmitigation.Applicability{Reason: "livepatched by KernelCare"})
	if got := bpf.ActiveKind("af_alg"); got != "" {
		t.Fatalf("af_alg backend = %q on an inapplicable host, want unset", got)
	}
}

// kernel_mitigations.enabled: false keeps every catalog program out of the
// kernel. AF_ALG then runs on the audit listener under auto and runs nothing
// under bpf, without an unavailable finding: the operator chose this.
func TestAFAlgHonorsKernelMitigationsKillSwitch(t *testing.T) {
	original := auditLogPath
	t.Cleanup(func() { auditLogPath = original })
	tmp := t.TempDir() + "/audit.log"
	auditLogPath = tmp
	if err := os.WriteFile(tmp, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	withFakeBPFProbe(t, func(context.Context, chan<- alert.Finding, *config.Config) (AFAlgLiveMonitor, error) {
		t.Fatal("BPF started although kernel mitigations are disabled")
		return nil, nil
	})
	off := false
	for _, tc := range []struct{ backend, mode string }{{"auto", "auditd-tail"}, {"bpf", ""}} {
		t.Run(tc.backend, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Detection.AFAlgBackend = tc.backend
			cfg.KernelMitigations.Enabled = &off
			ch := make(chan alert.Finding, 2)
			got := StartAFAlgLiveMonitor(ch, cfg, kmitigation.Applicability{Applicable: true})
			if got != nil {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				t.Cleanup(func() { got.Run(ctx) })
			}
			switch {
			case tc.mode == "" && got != nil:
				t.Fatalf("monitor %s started under bpf with mitigations disabled", got.Mode())
			case tc.mode != "" && (got == nil || got.Mode() != tc.mode):
				t.Fatalf("monitor = %v, want %s", got, tc.mode)
			}
			if len(ch) != 0 {
				t.Fatalf("emitted %d findings for a deliberate disable", len(ch))
			}
			if st := afAlgMitigationStatus(t); st.Mode != kmitigation.ModeOff || st.Reason != "disabled by kernel_mitigations.enabled" {
				t.Fatalf("status = %+v", st)
			}
		})
	}
}

func TestAFAlgDisabledCatalogReportsFailedAutoFallback(t *testing.T) {
	original := auditLogPath
	t.Cleanup(func() { auditLogPath = original })
	auditLogPath = t.TempDir() + "/missing"
	cfg := &config.Config{}
	off := false
	cfg.KernelMitigations.Enabled = &off
	ch := make(chan alert.Finding, 1)
	if got := StartAFAlgLiveMonitor(ch, cfg, kmitigation.Applicability{Applicable: true}); got != nil {
		t.Fatalf("unexpected backend %s", got.Mode())
	}
	f := receiveBPFUnavailableFinding(t, ch)
	if f.Severity != alert.High || !strings.Contains(f.Message, `choice="auto"`) || !strings.Contains(f.Details, "audit") {
		t.Fatalf("missing fallback failure: %+v", f)
	}
}
