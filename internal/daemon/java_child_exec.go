package daemon

import (
	"context"
	"maps"
	"path/filepath"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/processctx"
	"github.com/pidginhost/csm/internal/queuehealth"
)

// javaChildQueueSize bounds the shell and network tool starts waiting for
// their parent to be checked.
const javaChildQueueSize = 1024

// javaChildEmitInterval is how often one account and class may reach the
// alert channel. Notification is still decided once a day by the alert
// state; this only keeps a shell loop from filling the channel.
const javaChildEmitInterval = 10 * time.Minute

// inspectJavaChild is indirected so tests can observe what the worker asks.
var inspectJavaChild = checks.InspectJavaChild

// javaChildMonitor judges shell and network tool starts whose parent may be a
// JVM. The exec event loop only filters by name and queues; resolving the
// parent and reading the command line happen on the monitor's own goroutine.
// A start that does not fit the queue is counted in its health row.
type javaChildMonitor struct {
	alertCh chan<- alert.Finding
	queue   *queuehealth.Channel[ExecEvent]
	// Only the event loop accesses these path hints. A slot collision costs
	// an optional path. The child's kernel record still identifies the JVM.
	rootJVMs [javaChildQueueSize]struct {
		pid   uint32
		image javaImageID
		path  string
	}
	// last is the time each key was last delivered. Only the worker uses it.
	last      map[string]time.Time
	now       func() time.Time
	nextSweep time.Time
}

func newJavaChildMonitor(alertCh chan<- alert.Finding) *javaChildMonitor {
	return &javaChildMonitor{
		alertCh: alertCh,
		queue:   queuehealth.NewChannel[ExecEvent](javaChildQueueSize, time.Minute),
		last:    make(map[string]time.Time),
		now:     time.Now,
	}
}

// execFilenameMax is the longest execve path an exec event carries. A longer
// path arrives cut, and its basename is then wrong.
const execFilenameMax = 255

// javaChildProgram is the name a start is judged by: its execve path, or the
// kernel's name for it when the path was cut, since the kernel takes that
// name from the whole path.
func javaChildProgram(ev ExecEvent) string {
	if len(ev.Filename) >= execFilenameMax {
		return ev.Comm
	}
	return ev.Filename
}

// A root JVM start supplies a display path only. Its children carry their
// own evidence even when the JVM started before the monitor or under an alias.
func (m *javaChildMonitor) observe(ev ExecEvent) {
	if ev.RootJVMStart {
		if ev.RootJVM.leaderStart != 0 && ev.RootJVM.execID != 0 && len(ev.Filename) < execFilenameMax && filepath.Base(ev.Filename) == "java" {
			slot := &m.rootJVMs[ev.PID%javaChildQueueSize]
			slot.pid, slot.image, slot.path = ev.PID, ev.RootJVM, ev.Filename
		}
		return
	}
	if ev.PPID <= 1 || !checks.IsJavaChildCandidate(javaChildProgram(ev)) {
		return
	}
	if ev.JavaParent {
		ev.JVMAtExec = "java"
		slot := &m.rootJVMs[ev.PPID%javaChildQueueSize]
		if slot.pid == ev.PPID && slot.image == ev.ParentJVM && slot.path != "" {
			ev.JVMAtExec = slot.path
		}
	} else if ev.UID == 0 {
		return
	}
	m.queue.TrySend(ev)
}

// queueStatuses publishes the queue beside the exec reader's rows.
func (m *javaChildMonitor) queueStatuses(now time.Time) map[string]queuehealth.Status {
	return map[string]queuehealth.Status{"java_child": m.queue.Snapshot(now)}
}

// run judges queued starts until ctx ends. The process context cache answers
// for a parent that has already exited; attach adds process context to a
// finding before it is published.
func (m *javaChildMonitor) run(ctx context.Context, cache *processctx.Cache, attach func(*alert.Finding, ExecEvent)) {
	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case work := <-m.queue.Items():
			if ctx.Err() != nil {
				work.Ticket.Reject(time.Now())
				return
			}
			work.Process(func(ev ExecEvent) { m.judge(ctx, cache, ev, attach) })
		}
	}
}

func (m *javaChildMonitor) judge(ctx context.Context, cache *processctx.Cache, ev ExecEvent, attach func(*alert.Finding, ExecEvent)) {
	var cachedParentExe func() string
	if ev.UID != 0 && (ev.JVMAtExec == "" || ev.JVMAtExec == "java") {
		cachedParentExe = func() string {
			if pc, ok := cache.Get(int(ev.PPID)); ok {
				return pc.Exe
			}
			return ""
		}
	}
	f := inspectJavaChild(checks.JavaChildStart{
		PID: int(ev.PID), PPID: int(ev.PPID), UID: int(ev.UID),
		Program: javaChildProgram(ev), Comm: ev.Comm, Thread: ev.ParentComm, JVMAtExec: ev.JVMAtExec,
	}, cachedParentExe)
	if f == nil {
		return
	}
	if ctx.Err() != nil {
		m.queue.Lose(1)
		return
	}
	now := m.now()
	if !now.Before(m.nextSweep) {
		maps.DeleteFunc(m.last, func(_ string, last time.Time) bool {
			return now.Sub(last) >= javaChildEmitInterval
		})
		m.nextSweep = now.Add(javaChildEmitInterval)
	}
	if last, ok := m.last[f.DedupKey]; ok && now.Sub(last) < javaChildEmitInterval {
		return
	}
	if ev.UID != 0 {
		attach(f, ev)
	}
	// Cache arguments are truncated and may omit the flag identifying a
	// credential. Details already carries the redacted command we judged.
	for p := f.Process; p != nil; p = p.Parent {
		p.Cmdline = nil
	}
	if f.Process != nil {
		f.Process.Account = f.TenantID
	}
	if !alert.TryEnqueue(m.alertCh, *f) {
		return
	}
	m.last[f.DedupKey] = now
}

// start runs the worker until the returned stop is called. The caller stops
// calling observe before it calls stop; stop then waits for the worker,
// closes the queue and discards the starts still waiting in it.
func (m *javaChildMonitor) start(ctx context.Context, cache *processctx.Cache, attach func(*alert.Finding, ExecEvent)) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		m.run(ctx, cache, attach)
	}()
	return func() {
		cancel()
		wg.Wait()
		m.queue.Close()
		m.queue.DiscardPending()
	}
}
