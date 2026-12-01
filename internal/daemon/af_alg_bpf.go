//go:build linux && bpf

package daemon

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/kmitigation"
	"github.com/pidginhost/csm/internal/kmitigation/catalog/afalgblock"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/queuehealth"
)

type afAlgBPF struct {
	h       *kmitigation.Handle
	alertCh chan<- alert.Finding
	cfg     *config.Config
	count   atomic.Uint64
}

// tryStartBPFLSM loads the AF_ALG kernel mitigation entry through the
// mitigation runtime: block in enforce mode, detect in observe mode. It
// returns bpf.ErrUnsupported when the kernel cannot run the program; the
// coordinator then falls back to the audit-log listener. The daemon only
// calls it when the entry applies to this kernel.
func tryStartBPFLSM(_ context.Context, alertCh chan<- alert.Finding, cfg *config.Config) (AFAlgLiveMonitor, error) {
	res := kmitigation.Resolve(afalgblock.Entry, kmitigation.ConfiguredAuto, cfg.ObserveMode(),
		kmitigation.Applicability{Applicable: true}, bpf.Probe(), kmitigation.Built)
	if res.Mode == kmitigation.ModeOff {
		return nil, fmt.Errorf("%w: %s", bpf.ErrUnsupported, res.Reason)
	}
	h, err := kmitigation.Start(res.Mode, afalgblock.Entry.Spec)
	if err != nil {
		return nil, fmt.Errorf("start %s: %w", afalgblock.Entry.ID, err)
	}
	kmitigation.Record(afalgblock.Entry, res, h.Reader.EventCount)
	return &afAlgBPF{h: h, alertCh: alertCh, cfg: cfg}, nil
}

func (a *afAlgBPF) Mode() string       { return "bpf-lsm" }
func (a *afAlgBPF) EventCount() uint64 { return a.count.Load() }

func (a *afAlgBPF) QueueStatuses(now time.Time) map[string]queuehealth.Status {
	return a.h.Reader.QueueStatuses(now)
}

func (a *afAlgBPF) Run(ctx context.Context) {
	// The owner detaches the hook before cancellation closes its reader.
	stopReader := a.h.Reader.Start(context.WithoutCancel(ctx))
	defer func() {
		_ = a.h.Detach()
		stopReader()
		a.h.Close()
		count := a.h.Reader.EventCount()
		kmitigation.Record(afalgblock.Entry, kmitigation.Resolution{Mode: kmitigation.ModeOff, Reason: "monitor stopped"}, func() uint64 { return count })
		setAFAlgBackendMetric("none")
	}()

	errorsCh := a.h.Reader.Errors()
	eventsCh := a.h.Reader.Events()
	for {
		select {
		case <-ctx.Done():
			return
		case err, ok := <-errorsCh:
			if !ok {
				errorsCh = nil
				continue
			}
			emitBPFReaderError(a.alertCh, "AF_ALG", err)
		case work, ok := <-eventsCh:
			if !ok {
				return
			}
			work.Process(func(ev kmitigation.Event) {
				a.count.Add(1)
				a.handle(ev)
			})
		}
	}
}

func (a *afAlgBPF) handle(e kmitigation.Event) {
	ev := afAlgEventFromMitigation(e)
	if !alert.TryEnqueue(a.alertCh, afAlgBPFFinding(ev, e.Verdict)) {
		csmlog.Warn("af_alg bpf: alert channel full; finding dropped", "uid", ev.UID, "exe", ev.Exe)
	}
	reactToAFAlgEvent(a.cfg, ev)
}
