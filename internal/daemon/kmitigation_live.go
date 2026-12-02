package daemon

import (
	"context"
	"errors"
	"fmt"
	"strings"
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
		kmitigation.RecordLoadFailure(e, err)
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

// kmitigationAlertWindow bounds findings per (uid, verdict): the first event
// reports at once, the rest of the window folds into one summary.
const kmitigationAlertWindow = time.Minute

type coalesceKey struct {
	uid     uint32
	refused bool
}

// kmitigationSummaryProcs caps how many distinct processes a summary names.
const kmitigationSummaryProcs = 8

type coalesceState struct {
	windowStart time.Time
	suppressed  uint64
	last        kmitigation.Event
	procs       []mitigationProcess
	otherProcs  uint64 // repeats from processes beyond the cap
}

type mitigationProcess struct {
	pid  uint32
	comm string
}

// kmitigationBackend consumes one generic entry's events. handle and flush
// run on the Run goroutine only.
type kmitigationBackend struct {
	entry   kmitigation.Entry
	h       *kmitigation.Handle
	alertCh chan<- alert.Finding
	count   atomic.Uint64
	now     func() time.Time
	seen    map[coalesceKey]*coalesceState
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

	b.consume(ctx, b.h.Reader.Events(), b.h.Reader.Errors())
}

func (b *kmitigationBackend) consume(ctx context.Context, eventsCh <-chan queuehealth.Work[kmitigation.Event], errorsCh <-chan error) {
	tick := time.NewTicker(kmitigationAlertWindow / 6)
	defer tick.Stop()
	defer b.flush(true)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			b.flush(false)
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
	if b.seen == nil {
		b.seen = map[coalesceKey]*coalesceState{}
	}
	now := b.clock()
	key := coalesceKey{uid: ev.UID, refused: ev.Verdict.Refused()}
	if st := b.seen[key]; st != nil {
		if now.Sub(st.windowStart) < kmitigationAlertWindow {
			st.add(ev)
			return
		}
		// The window ended between flush ticks: report it before reuse.
		if st.suppressed > 0 {
			b.emit(b.summary(st))
		}
	}
	b.seen[key] = &coalesceState{windowStart: now}
	b.emit(kernelMitigationFinding(b.entry, ev))
}

func (st *coalesceState) add(ev kmitigation.Event) {
	st.suppressed++
	st.last = ev
	for _, p := range st.procs {
		if p.pid == ev.PID {
			return
		}
	}
	if len(st.procs) < kmitigationSummaryProcs {
		st.procs = append(st.procs, mitigationProcess{pid: ev.PID, comm: ev.Comm})
		return
	}
	st.otherProcs++
}

// summary reports a window's repeats with the processes behind them.
func (b *kmitigationBackend) summary(st *coalesceState) alert.Finding {
	f := kernelMitigationReport(b.entry, st.last)
	f.Message += fmt.Sprintf(", %d more within %s", st.suppressed, kmitigationAlertWindow)
	var procs strings.Builder
	for i, p := range st.procs {
		if i != 0 {
			procs.WriteString(", ")
		}
		fmt.Fprintf(&procs, "pid=%d comm=%q", p.pid, p.comm)
	}
	f.Details += "\nRepeats came from: " + procs.String()
	if st.otherProcs > 0 {
		f.Details += fmt.Sprintf(", and %d events from other processes", st.otherProcs)
	}
	return f
}

// flush retires expired windows, including partial windows when the reader stops.
func (b *kmitigationBackend) flush(final bool) {
	now := b.clock()
	for key, st := range b.seen {
		if !final && now.Sub(st.windowStart) < kmitigationAlertWindow {
			continue
		}
		if st.suppressed > 0 {
			b.emit(b.summary(st))
		}
		delete(b.seen, key)
	}
}

func (b *kmitigationBackend) clock() time.Time {
	if b.now != nil {
		return b.now()
	}
	return time.Now()
}

func (b *kmitigationBackend) emit(f alert.Finding) {
	if !alert.TryEnqueue(b.alertCh, f) {
		csmlog.Warn("kernel mitigation: alert channel full; finding dropped", "id", b.entry.ID, "message", f.Message)
	}
}
