package daemon

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/kmitigation"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/metrics"
)

// AFAlgLiveMonitor was the local name for the live-monitor interface;
// it is now an alias of the shared bpf.Backend. Existing call sites in
// reactToAFAlgEvent etc. continue to compile.
type AFAlgLiveMonitor = bpf.Backend

// AFAlgBackend* are the operator-facing cfg.Detection.AFAlgBackend values.
// Reuse bpf constants where the public value already matches.
const (
	AFAlgBackendAuto   = bpf.BackendAuto
	AFAlgBackendBPF    = bpf.BackendBPF
	AFAlgBackendAuditd = "auditd"
	AFAlgBackendNone   = bpf.BackendNone
)

var (
	afAlgBackendMetricOnce sync.Once
	afAlgBackendMetric     *metrics.GaugeVec
)

func ensureAFAlgBackendMetric() {
	afAlgBackendMetricOnce.Do(func() {
		afAlgBackendMetric = metrics.NewGaugeVec(
			"csm_af_alg_backend",
			"Active AF_ALG (Copy Fail) live-monitor backend; 1 for the selected kind, 0 otherwise.",
			[]string{"kind"},
		)
		metrics.MustRegister("csm_af_alg_backend", afAlgBackendMetric)
	})
}

func setAFAlgBackendMetric(active string) {
	ensureAFAlgBackendMetric()
	for _, k := range []string{"bpf-lsm", "auditd-tail", "none"} {
		v := 0.0
		if k == active {
			v = 1.0
		}
		afAlgBackendMetric.With(k).Set(v)
	}

	switch active {
	case "bpf-lsm":
		bpf.SetActive("af_alg", bpf.BackendBPF)
	case "auditd-tail":
		bpf.SetActive("af_alg", bpf.BackendLegacy)
	default:
		bpf.SetActive("af_alg", bpf.BackendNone)
	}
}

// StartAFAlgLiveMonitor returns the live monitor selected by
// cfg.Detection.AFAlgBackend. "" / "auto" tries BPF LSM first (when
// compiled in and kernel-supported) and falls back to the audit listener.
// "bpf" requires BPF — no audit fallback if BPF is unavailable, useful for
// hosts where the operator deliberately wants the kernel-side program or
// nothing (it refuses in enforce mode and reports in observe mode). When app
// says the AF_ALG entry does not apply to this kernel, nothing starts. "auditd" pins the audit listener even on BPF-capable hosts, the
// kill switch when a BPF-tagged release misbehaves. "none" disables the
// live monitor (the periodic critical-tier check still runs). Returns nil
// when no backend ends up active; the metric csm_af_alg_backend{kind=...}
// reflects whichever path was selected.
func StartAFAlgLiveMonitor(alertCh chan<- alert.Finding, cfg *config.Config, app kmitigation.Applicability) AFAlgLiveMonitor {
	choice := strings.ToLower(strings.TrimSpace(cfg.Detection.AFAlgBackend))
	if choice == "" {
		choice = AFAlgBackendAuto
	}
	switch choice {
	case AFAlgBackendAuto, AFAlgBackendBPF, AFAlgBackendAuditd, AFAlgBackendNone:
	default:
		csmlog.Warn("af_alg live monitor: unknown backend choice, falling back to auto",
			"value", choice,
		)
		choice = AFAlgBackendAuto
	}

	if choice == AFAlgBackendNone {
		csmlog.Info("af_alg live monitor: disabled by config")
		setAFAlgBackendMetric("none")
		recordAFAlgMitigation(kmitigation.Resolution{Mode: kmitigation.ModeOff, Reason: "disabled by detection.af_alg_backend"})
		return nil
	}
	if choice == AFAlgBackendAuditd {
		recordAFAlgMitigation(kmitigation.Resolution{Mode: kmitigation.ModeOff, Reason: "detection.af_alg_backend: auditd"})
	}

	if !app.Applicable {
		if choice != AFAlgBackendAuditd {
			recordAFAlgMitigation(kmitigation.Resolution{Mode: kmitigation.ModeOff, Reason: app.Reason})
		}
		// No monitor applies here, so no backend kind is reported; doctor
		// would otherwise warn about a missing live backend.
		csmlog.Info("af_alg live listener: skipped", "reason", app.Reason)
		return nil
	}

	// The operator turned every kernel mitigation program off: auto keeps
	// the audit listener, bpf (BPF or nothing) runs nothing. Deliberate, so
	// no unavailable finding.
	if !cfg.KernelMitigationsEnabled() && (choice == AFAlgBackendAuto || choice == AFAlgBackendBPF) {
		recordAFAlgMitigation(kmitigation.Resolution{Mode: kmitigation.ModeOff, Reason: "disabled by kernel_mitigations.enabled"})
		csmlog.Info("af_alg live monitor: kernel program disabled by kernel_mitigations.enabled", "choice", choice)
		if choice == AFAlgBackendBPF {
			setAFAlgBackendMetric("none")
			return nil
		}
		choice = AFAlgBackendAuditd
	}

	var bpfErr error
	if choice == AFAlgBackendAuto || choice == AFAlgBackendBPF {
		if mon, err := tryStartBPFLSMFn(context.Background(), alertCh, cfg); err == nil && mon != nil {
			csmlog.Info("af_alg live monitor", "backend", "bpf-lsm", "choice", choice)
			setAFAlgBackendMetric("bpf-lsm")
			return mon
		} else if err != nil {
			bpfErr = err
			recordAFAlgMitigation(kmitigation.Resolution{Mode: kmitigation.ModeOff, Reason: err.Error()})
			csmlog.Info("af_alg live monitor: BPF LSM unavailable",
				"state", "bpf-lsm-unsupported",
				"reason", err.Error(),
				"choice", choice,
			)
			if choice == AFAlgBackendBPF {
				csmlog.Warn("af_alg live monitor: af_alg_backend=bpf but BPF unavailable; no live detection",
					"reason", err.Error(),
				)
				setAFAlgBackendMetric("none")
				emitBPFUnavailableFinding(alertCh, "af_alg", choice, "", err)
				return nil
			}
		}
	}

	listener, err := NewAFAlgAuditListener(alertCh, cfg) //nolint:staticcheck // The Linux constructor is fallible; the non-Linux stub always returns an error.
	if err != nil {                                      //nolint:staticcheck // The Linux constructor can also succeed.
		csmlog.Warn("af_alg live monitor: auditd fallback unavailable", "err", err)
		setAFAlgBackendMetric("none")
		if bpfErr != nil {
			emitBPFUnavailableFinding(alertCh, "af_alg", choice, "", fmt.Errorf("BPF unavailable: %w; audit fallback unavailable: %w", bpfErr, err))
		}
		return nil
	}
	csmlog.Info("af_alg live monitor", "backend", "auditd-tail", "choice", choice)
	setAFAlgBackendMetric("auditd-tail")
	if bpfErr != nil {
		emitBPFUnavailableFinding(alertCh, "af_alg", choice, "auditd-tail", bpfErr)
	}
	return listener
}

// tryStartBPFLSMFn is a package-level indirection so tests can substitute a
// fake for the BPF probe path without needing the bpf build tag or kernel
// privileges. Production code goes through tryStartBPFLSM, which is the
// stub on default builds and the real probe on -tags bpf builds.
var tryStartBPFLSMFn = tryStartBPFLSM
