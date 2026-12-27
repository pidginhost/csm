//go:build linux && bpf

package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	bpfprog "github.com/pidginhost/csm/internal/daemon/connection_bpfprog"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/queuehealth"
	"github.com/pidginhost/csm/internal/verdict"
)

type connectionBPF struct {
	objs     *bpfprog.ConnectionObjects
	link4    link.Link
	link6    link.Link
	reader   *bpf.Reader[ConnectionEvent]
	alertCh  chan<- alert.Finding
	cfg      *config.Config
	count    atomic.Uint64
	enricher *verdictEnricher

	enforceMu    sync.Mutex // guards kernel, uidRefresher and stopped
	kernel       bpfEnforcement
	uidRefresher *UIDRefresher // nil while the kernel holds no enforce policy
	stopped      bool
	enforced     atomic.Bool // kernel.active, for readers without the lock
}

// startConnectionBPF loads the BPF objects, attaches connect4 + connect6 to
// the unified cgroup root, and prepares the ringbuf reader. Returns
// bpf.ErrUnsupported when the kernel cap probe says cgroup-sock or ringbuf
// is unusable, so the coordinator can fall through to the legacy poller
// cleanly.
func startConnectionBPF(_ context.Context, alertCh chan<- alert.Finding, cfg *config.Config) (*connectionBPF, error) {
	caps := bpf.Probe()
	if !caps.CgroupSock || !caps.Ringbuf {
		return nil, bpf.ErrUnsupported
	}

	cgroupPath, err := unifiedCgroupRoot()
	if err != nil {
		return nil, fmt.Errorf("cgroup v2 root: %w", err)
	}

	objs := &bpfprog.ConnectionObjects{}
	if err = bpfprog.LoadConnectionObjects(objs, nil); err != nil {
		return nil, fmt.Errorf("load BPF objects: %w", err)
	}

	c := &connectionBPF{
		objs:    objs,
		alertCh: alertCh,
		cfg:     cfg,
		enricher: newVerdictEnricher(verdictEnricherOpts{
			Ask: func(ctx context.Context, req verdict.Request) (verdict.Response, error) {
				return askBPFVerdict(ctx, activeConnectionCfg(cfg), req)
			},
			Workers: 4,
			Queue:   256,
			TTL:     time.Minute,
		}),
	}

	c.kernel = bpfEnforcement{
		installSafeUIDs: c.refreshSafeUIDs,
		changeInfra:     func(dest infraDest, present bool) error { return changeInfraDest(objs.InfraDests, dest, present) },
		installPorts:    func(ports []uint16) error { return installProtectedPorts(objs.ProtectedPorts, ports) },
		installPolicy:   func(pol BPFEnforcementPolicy) error { return installBPFEnforcementPolicy(objs.Policy, pol) },
	}

	// Install the policy and its exemptions BEFORE attaching the cgroup programs
	// so the first connect of a hosted UID does not race the first refresh.
	c.reconcileEnforcement()

	l4, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgroupPath,
		Attach:  ebpf.AttachCGroupInet4Connect,
		Program: objs.CsmConnect4,
	})
	if err != nil {
		c.closeEnforcement()
		_ = objs.Close()
		return nil, fmt.Errorf("attach connect4: %w", err)
	}
	l6, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgroupPath,
		Attach:  ebpf.AttachCGroupInet6Connect,
		Program: objs.CsmConnect6,
	})
	if err != nil {
		_ = l4.Close()
		c.closeEnforcement()
		_ = objs.Close()
		return nil, fmt.Errorf("attach connect6: %w", err)
	}

	reader, err := bpf.NewReader[ConnectionEvent](objs.Events, objs.QueueStats, decodeConnectionEvent)
	if err != nil {
		_ = l4.Close()
		_ = l6.Close()
		c.closeEnforcement()
		_ = objs.Close()
		return nil, fmt.Errorf("ringbuf reader: %w", err)
	}

	c.link4, c.link6, c.reader = l4, l6, reader
	return c, nil
}

// reconcileEnforcement installs the policy of the live config in the kernel.
// Failures are logged: the reload that led here is already published.
func (c *connectionBPF) reconcileEnforcement() {
	c.enforceMu.Lock()
	defer c.enforceMu.Unlock()
	if c.stopped {
		return
	}
	// A refresh in flight could restore an exemption this pass removes.
	c.stopUIDRefresher()

	if err := c.kernel.apply(BuildBPFEnforcementPolicy(activeConnectionCfg(c.cfg))); err != nil {
		csmlog.Error("bpf enforcement policy install failed", "err", err, "kernel_enforcing", c.kernel.enforcing())
	}
	c.enforced.Store(c.kernel.active)

	// The refresher exempts newly added system and MTA users.
	if c.kernel.enforcing() {
		c.uidRefresher = NewUIDRefresher(UIDRefresherConfig{
			Interval: 5 * time.Minute,
			Refresh: func() error {
				if err := c.refreshSafeUIDs(); err != nil {
					BumpUIDRefreshFailure()
					return err
				}
				BumpUIDRefresh()
				return nil
			},
		})
		c.uidRefresher.Start()
	}
}

func (c *connectionBPF) refreshSafeUIDs() error {
	uids, err := safeUIDsFromPasswd("/etc/passwd", activeConnectionCfg(c.cfg))
	if err != nil {
		return err
	}
	return installSafeUIDs(c.objs.SafeUids, uids)
}

func (c *connectionBPF) enforcementActive() bool { return c.enforced.Load() }

// closeEnforcement makes later reloads leave the maps alone; the caller
// detaches the programs and closes the maps.
func (c *connectionBPF) closeEnforcement() {
	c.enforceMu.Lock()
	defer c.enforceMu.Unlock()
	c.stopped = true
	c.enforced.Store(false)
	c.stopUIDRefresher()
}

func (c *connectionBPF) stopUIDRefresher() {
	if c.uidRefresher != nil {
		c.uidRefresher.Stop()
		c.uidRefresher = nil
	}
}

func (c *connectionBPF) Mode() string       { return "bpf" }
func (c *connectionBPF) EventCount() uint64 { return c.count.Load() }

func (c *connectionBPF) QueueStatuses(now time.Time) map[string]queuehealth.Status {
	states := c.reader.QueueStatuses(now)
	for name, state := range c.enricher.QueueStatuses(now) {
		states[name] = state
	}
	return states
}

func (c *connectionBPF) Run(ctx context.Context) {
	stopReader := c.reader.Start(ctx)
	c.consume(ctx, c.reader.Events(), c.reader.Errors(), func() {
		c.closeEnforcement()
		_ = c.link4.Close()
		_ = c.link6.Close()
		stopReader()
		_ = c.objs.Close()
	})
}

func (c *connectionBPF) consume(ctx context.Context, eventsCh <-chan queuehealth.Work[ConnectionEvent], errorsCh <-chan error, stop func()) {
	pcCache, pcEnr := ProcessCtx()
	// Verdict enrichment runs beside this loop, never inside it: the callback
	// is a network round trip and this goroutine is the only reader of a
	// 256-slot delivery queue.
	enricher := c.enricher
	// The reader can also close independently of ctx.
	enrichCtx, stopEnricher := context.WithCancel(ctx)
	enricher.start(enrichCtx)
	var confirmer outboundConfirmer
	defer func() {
		// Detach the kernel producers before waiting on configuration or
		// DNS. Confirmations can still use the verdict cache while draining.
		stop()
		confirmer.wait()
		checks.WaitForProxyRefreshes()
		stopEnricher()
		enricher.wait()
	}()
	// Resolve MTA identities once; platform.Detect() probes the FS so
	// keep it out of the per-event hot path.
	mta := platform.LocalMTAIdentities(platform.Detect())
	// Cancellation stops the reader, which closes both channels. Drain
	// every decoded event and any last reader error before returning.
	for errorsCh != nil || eventsCh != nil {
		select {
		case err, ok := <-errorsCh:
			if !ok {
				errorsCh = nil
				continue
			}
			emitBPFReaderError(c.alertCh, "connection", err)
		case work, ok := <-eventsCh:
			if !ok {
				eventsCh = nil
				continue
			}
			work.Process(func(ev ConnectionEvent) {
				c.count.Add(1)
				user := checks.LookupUser(ev.UID)
				liveCfg := activeConnectionCfg(c.cfg)
				for _, finding := range evaluateConnectionEvent(ctx, liveCfg, mta, ev, user) {
					attachProcessCtxToFinding(pcCache, pcEnr, &finding, ev)
					confirmer.report(finding, ev.UID, func() bool {
						return !checks.IsProxyBackend(ev.UID, user, ev.DstIP, ev.DstPort)
					}, func(finding alert.Finding) {
						if bpfVerdictEnabled(liveCfg, ev) {
							enricher.annotate(&finding, ev.DstIP.String(),
								bpfVerdictReason(finding.Check, ev.DstPort), finding.Severity.String())
						}
						if !alert.TryEnqueue(c.alertCh, finding) {
							csmlog.Warn("connection bpf: alert channel full, dropping finding")
						}
					})
				}
			})
		}
	}
}

// unifiedCgroupRoot returns the path to the cgroup v2 unified hierarchy
// root, or an error if no cgroup v2 mount is found. The presence of
// cgroup.controllers under the path is the standard cgroup v2 marker;
// cgroup v1 mounts at /sys/fs/cgroup do not have it.
func unifiedCgroupRoot() (string, error) {
	for _, p := range []string{"/sys/fs/cgroup", "/sys/fs/cgroup/unified"} {
		st, err := os.Stat(p)
		if err != nil || !st.IsDir() {
			continue
		}
		if _, err := os.Stat(p + "/cgroup.controllers"); err == nil {
			return p, nil
		}
	}
	return "", errors.New("no cgroup v2 unified hierarchy found")
}
