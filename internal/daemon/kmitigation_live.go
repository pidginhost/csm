package daemon

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/kmitigation"
	"github.com/pidginhost/csm/internal/kmitigation/catalog"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/obs"
	"github.com/pidginhost/csm/internal/queuehealth"
)

// Seams so tests can drive the generic loop without the bpf build tag or
// kernel privileges.
var (
	kmitigationBuilt        = kmitigation.Built
	kmitigationCaps         = bpf.Probe
	startKernelMitigationFn = kmitigation.Start
)

// startKernelMitigations starts every catalog entry that has no owner. An
// entry that cannot start is reported in status and skipped; the others and
// the daemon carry on.
func (d *Daemon) startKernelMitigations(facts kmitigation.HostFacts) {
	for _, w := range d.cfg.KernelMitigationWarnings() {
		csmlog.Warn("kernel mitigation configuration", "field", w.Field, "reason", w.Message)
	}
	for _, e := range catalog.All() {
		if e.Owner != "" {
			continue
		}
		if b := startKernelMitigation(d.alertCh, d.cfg, e, facts); b != nil {
			d.runKernelMitigation(e.ID, b)
		}
	}
	if b := startUnexplainedRoot(d.alertCh, d.cfg, facts); b != nil {
		d.runKernelMitigation(kmitigation.UnexplainedRoot.ID, b)
	}
}

// runKernelMitigation publishes a started entry's queues and runs it until
// the daemon stops.
func (d *Daemon) runKernelMitigation(id string, b *kmitigationBackend) {
	d.registerBackendQueues("bpf.kmitigation."+id, b)
	d.wg.Add(1)
	obs.Go("kmitigation-"+id, func() {
		defer d.wg.Done()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() { <-d.stopCh; cancel() }()
		b.Run(ctx)
	})
}

// resolveKernelMitigation decides an entry's mode and records it when off.
// ok is false when the entry must not load. An explicit block or detect
// setting that cannot take effect on an applicable host is reported as
// bpf_unavailable; auto stays quiet on hosts without support.
func resolveKernelMitigation(alertCh chan<- alert.Finding, cfg *config.Config, e kmitigation.Entry, facts kmitigation.HostFacts) (res kmitigation.Resolution, explicit, ok bool) {
	if !cfg.KernelMitigationsEnabled() {
		kmitigation.Record(e, kmitigation.Resolution{Mode: kmitigation.ModeOff, Reason: "disabled by kernel_mitigations.enabled"}, nil)
		return res, false, false
	}
	configured := kmitigation.Configured(cfg.KernelMitigationSetting(e.ID))
	explicit = configured == kmitigation.ConfiguredBlock || configured == kmitigation.ConfiguredDetect
	app := kmitigation.Applicable(e, facts)
	res = kmitigation.Resolve(e, configured, cfg.ObserveMode(), app, kmitigationCaps(), kmitigationBuilt)
	if res.Mode == kmitigation.ModeOff {
		kmitigation.Record(e, res, nil)
		csmlog.Info("kernel mitigation: off", "id", e.ID, "reason", res.Reason)
		if explicit && app.Applicable {
			emitBPFUnavailableFinding(alertCh, e.ID, string(configured), "", errors.New(res.Reason))
		}
		return res, explicit, false
	}
	return res, explicit, true
}

// kernelMitigationLoadFailed records an entry that resolved to a mode but did
// not load. Only an explicit setting raises bpf_unavailable.
func kernelMitigationLoadFailed(alertCh chan<- alert.Finding, cfg *config.Config, e kmitigation.Entry, res kmitigation.Resolution, explicit bool, err error) {
	kmitigation.RecordLoadFailure(e, err)
	csmlog.Warn("kernel mitigation: not started", "id", e.ID, "mode", res.Mode, "err", err)
	if explicit {
		emitBPFUnavailableFinding(alertCh, e.ID, cfg.KernelMitigationSetting(e.ID), "", err)
	}
}

// startKernelMitigation resolves and loads one unowned catalog entry.
func startKernelMitigation(alertCh chan<- alert.Finding, cfg *config.Config, e kmitigation.Entry, facts kmitigation.HostFacts) *kmitigationBackend {
	res, explicit, ok := resolveKernelMitigation(alertCh, cfg, e, facts)
	if !ok {
		return nil
	}
	h, err := startKernelMitigationFn(res.Mode, e.Spec)
	if err != nil {
		kernelMitigationLoadFailed(alertCh, cfg, e, res, explicit, err)
		return nil
	}
	kmitigation.Record(e, res, h.Reader.EventCount)
	csmlog.Info("kernel mitigation: started", "id", e.ID, "mode", res.Mode, "reason", res.Reason)
	return newKmitigationBackend(e, h, alertCh)
}

// kmitigationBackend consumes one generic entry's events. handle runs on the
// Run goroutine only.
type kmitigationBackend struct {
	entry  kmitigation.Entry
	h      *kmitigation.Handle
	alerts *mitigationAlerts
	count  atomic.Uint64
}

func newKmitigationBackend(e kmitigation.Entry, h *kmitigation.Handle, alertCh chan<- alert.Finding) *kmitigationBackend {
	return &kmitigationBackend{entry: e, h: h, alerts: &mitigationAlerts{
		id:      e.ID,
		alertCh: alertCh,
		finding: func(ev kmitigation.Event) alert.Finding { return kernelMitigationFinding(e, ev) },
		report:  func(ev kmitigation.Event) alert.Finding { return kernelMitigationReport(e, ev) },
	}}
}

func (b *kmitigationBackend) Mode() string {
	if b.entry.Needs.LSMAttach {
		return "bpf-lsm"
	}
	return bpf.BackendBPF
}

func (b *kmitigationBackend) EventCount() uint64 { return b.count.Load() }

func (b *kmitigationBackend) QueueStatuses(now time.Time) map[string]queuehealth.Status {
	return b.h.Reader.QueueStatuses(now)
}

func (b *kmitigationBackend) Run(ctx context.Context) {
	// The owner detaches the hook before cancellation closes its reader.
	stopReader := b.h.Reader.Start(context.WithoutCancel(ctx))
	defer func() {
		_ = b.h.Detach()
		stopReader()
		b.h.Close()
		count := b.h.Reader.EventCount()
		kmitigation.Record(b.entry, kmitigation.Resolution{Mode: kmitigation.ModeOff, Reason: "monitor stopped"}, func() uint64 { return count })
	}()

	consumeMitigationEvents(ctx, b.h.Reader.Events(), b.h.Reader.Errors(), b.entry.ID, b.alerts, b.handle)
}

func (b *kmitigationBackend) handle(ev kmitigation.Event) {
	b.count.Add(1)
	b.alerts.handle(ev)
}
