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
		b := startKernelMitigation(d.alertCh, d.cfg, e, facts)
		if b == nil {
			continue
		}
		d.registerBackendQueues("bpf.kmitigation."+e.ID, b)
		d.wg.Add(1)
		obs.Go("kmitigation-"+e.ID, func() {
			defer d.wg.Done()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { <-d.stopCh; cancel() }()
			b.Run(ctx)
		})
	}
}

// startKernelMitigation resolves and loads one unowned entry. An explicit
// block or detect setting that cannot take effect on an applicable host is
// reported as bpf_unavailable; auto stays quiet on hosts without support.
func startKernelMitigation(alertCh chan<- alert.Finding, cfg *config.Config, e kmitigation.Entry, facts kmitigation.HostFacts) *kmitigationBackend {
	if !cfg.KernelMitigationsEnabled() {
		kmitigation.Record(e, kmitigation.Resolution{Mode: kmitigation.ModeOff, Reason: "disabled by kernel_mitigations.enabled"}, nil)
		return nil
	}
	configured := kmitigation.Configured(cfg.KernelMitigationSetting(e.ID))
	explicit := configured == kmitigation.ConfiguredBlock || configured == kmitigation.ConfiguredDetect
	app := kmitigation.Applicable(e, facts)
	res := kmitigation.Resolve(e, configured, cfg.ObserveMode(), app, kmitigationCaps(), kmitigationBuilt)
	if res.Mode == kmitigation.ModeOff {
		kmitigation.Record(e, res, nil)
		csmlog.Info("kernel mitigation: off", "id", e.ID, "reason", res.Reason)
		if explicit && app.Applicable {
			emitBPFUnavailableFinding(alertCh, e.ID, string(configured), "", errors.New(res.Reason))
		}
		return nil
	}
	h, err := startKernelMitigationFn(res.Mode, e.Spec)
	if err != nil {
		reason := "load failed: " + err.Error()
		kmitigation.Record(e, kmitigation.Resolution{Mode: kmitigation.ModeOff, Reason: reason}, nil)
		csmlog.Warn("kernel mitigation: not started", "id", e.ID, "mode", res.Mode, "err", err)
		if explicit {
			emitBPFUnavailableFinding(alertCh, e.ID, string(configured), "", err)
		}
		return nil
	}
	kmitigation.Record(e, res, h.Reader.EventCount)
	csmlog.Info("kernel mitigation: started", "id", e.ID, "mode", res.Mode, "reason", res.Reason)
	return &kmitigationBackend{entry: e, h: h, alertCh: alertCh}
}

// kmitigationBackend consumes one generic entry's events.
type kmitigationBackend struct {
	entry   kmitigation.Entry
	h       *kmitigation.Handle
	alertCh chan<- alert.Finding
	count   atomic.Uint64
}

func (b *kmitigationBackend) Mode() string       { return "bpf-lsm" }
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

	errorsCh := b.h.Reader.Errors()
	eventsCh := b.h.Reader.Events()
	for {
		select {
		case <-ctx.Done():
			return
		case err, ok := <-errorsCh:
			if !ok {
				errorsCh = nil
				continue
			}
			emitBPFReaderError(b.alertCh, b.entry.ID, err)
		case work, ok := <-eventsCh:
			if !ok {
				return
			}
			work.Process(b.handle)
		}
	}
}

func (b *kmitigationBackend) handle(ev kmitigation.Event) {
	b.count.Add(1)
	if !alert.TryEnqueue(b.alertCh, kernelMitigationFinding(b.entry, ev)) {
		csmlog.Warn("kernel mitigation: alert channel full; finding dropped", "id", b.entry.ID, "uid", ev.UID)
	}
}
