package daemon

import (
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/kmitigation"
	csmlog "github.com/pidginhost/csm/internal/log"
)

// tryStartUnexplainedRootFn is the seam tests replace to start the entry
// without the bpf build tag or kernel privileges.
var tryStartUnexplainedRootFn = startUnexplainedRootBPF

// startUnexplainedRoot resolves and loads the unexplained-root entry, which
// kmitigation.Start cannot load: its programs are kprobes, tracepoints and a
// task iterator.
func startUnexplainedRoot(alertCh chan<- alert.Finding, cfg *config.Config, facts kmitigation.HostFacts) *kmitigationBackend {
	e := kmitigation.UnexplainedRoot
	res, explicit, ok := resolveKernelMitigation(alertCh, cfg, e, facts)
	if !ok {
		return nil
	}
	h, reason, err := tryStartUnexplainedRootFn()
	if err != nil {
		kernelMitigationLoadFailed(alertCh, cfg, e, res, explicit, err)
		return nil
	}
	if reason != "" {
		if res.Reason != "" {
			res.Reason += "; "
		}
		res.Reason += reason
	}
	kmitigation.Record(e, res, h.Reader.EventCount)
	csmlog.Info("kernel mitigation: started", "id", e.ID, "mode", res.Mode, "reason", res.Reason)
	b := newKmitigationBackend(e, h, alertCh)
	b.alerts.finding = func(ev kmitigation.Event) alert.Finding {
		f := unexplainedRootFinding(ev)
		cache, _ := ProcessCtx()
		attachUnexplainedRootProcess(cache, &f, ev)
		return f
	}
	b.alerts.report = unexplainedRootReport
	b.alerts.class = unexplainedRootClass
	return b
}
