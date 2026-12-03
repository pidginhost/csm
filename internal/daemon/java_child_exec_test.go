package daemon

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/processctx"
	"github.com/pidginhost/csm/internal/queuehealth"
	"github.com/pidginhost/csm/internal/state"
)

func stubJavaChildInspect(t *testing.T, fn func(checks.JavaChildStart, func() string) *alert.Finding) {
	t.Helper()
	old := inspectJavaChild
	inspectJavaChild = fn
	t.Cleanup(func() { inspectJavaChild = old })
}

func newTestJavaChildCache() *processctx.Cache {
	return processctx.NewCache(16, time.Minute)
}

// The exec event loop only filters by name and queues; the JVM check runs on
// the worker. A root start is queued too: a root JVM's shell runs as root.
func TestJavaChildObserveFiltersOnEventLoop(t *testing.T) {
	m := newJavaChildMonitor(make(chan alert.Finding, 1))
	for _, ev := range []ExecEvent{
		{UID: 1001, PID: 11, PPID: 0, Filename: "/bin/sh"},
		{UID: 1001, PID: 12, PPID: 1, Filename: "/bin/sh"},
		{UID: 1001, PID: 13, PPID: 4000, Filename: "/usr/bin/git"},
		{UID: 1001, PID: 14, PPID: 4000, Filename: "/usr/lib/jvm/java-17-openjdk/lib/jspawnhelper"},
	} {
		m.observe(ev)
	}
	if depth := m.queue.Snapshot(time.Now()).Depth; depth != 0 {
		t.Fatalf("queued %d starts, want none", depth)
	}
	m.observe(ExecEvent{UID: 1001, PID: 20, PPID: 4000, Filename: "/bin/sh"})
	m.observe(ExecEvent{UID: 1001, PID: 21, PPID: 4000, Filename: "/usr/bin/curl"})
	m.observe(ExecEvent{UID: 0, PID: 22, PPID: 4000, Filename: "/bin/sh", JavaParent: true})
	var queued []uint32
	for range 3 {
		select {
		case work := <-m.queue.Items():
			work.Process(func(ev ExecEvent) { queued = append(queued, ev.PID) })
		default:
		}
	}
	if len(queued) != 3 || queued[0] != 20 || queued[1] != 21 || queued[2] != 22 {
		t.Fatalf("queued PIDs %v, want the shell, the tool and the root shell", queued)
	}
}

// A root JVM path describes only that image. Losing its start record or
// reusing its PID must leave the parent evidence from the child intact.
func TestJavaChildRootParentIdentity(t *testing.T) {
	m := newJavaChildMonitor(make(chan alert.Finding, 1))
	id := javaImageID{100, 5}
	m.observe(ExecEvent{UID: 0, PID: 50, RootJVMStart: true, RootJVM: id, Filename: "/opt/jdk/bin/java"})
	for _, tc := range []struct {
		parent javaImageID
		want   string
	}{
		{id, "/opt/jdk/bin/java"},
		{javaImageID{101, 5}, "java"},
		{javaImageID{100, 6}, "java"},
	} {
		m.observe(ExecEvent{UID: 0, PID: 51, PPID: 50, Filename: "/bin/sh", JavaParent: true, ParentJVM: tc.parent})
		select {
		case work := <-m.queue.Items():
			work.Process(func(ev ExecEvent) {
				if ev.JVMAtExec != tc.want {
					t.Errorf("parent = %q, want %q", ev.JVMAtExec, tc.want)
				}
			})
		default:
			t.Fatal("confirmed child was not queued")
		}
	}
	m.observe(ExecEvent{UID: 0, PID: 52, PPID: 50, Filename: "/bin/sh", RootJVMStart: true, RootJVM: id, JavaParent: true, ParentJVM: id})
	if m.queue.Snapshot(time.Now()).Depth != 0 {
		t.Fatal("JVM start under a shell alias counted as its own child")
	}
}

// The BPF program cuts the execve path to fit its buffer, which can leave a
// wrong basename. The kernel names the start from the whole path, so its
// name decides then.
func TestJavaChildCutFilenameJudgedByComm(t *testing.T) {
	cut := func(path string) string {
		b := make([]byte, execEventSize)
		copy(b[44:44+255], path)
		ev, err := decodeExecEvent(b)
		if err != nil {
			t.Fatal(err)
		}
		return ev.Filename
	}
	padding := "/" + strings.Repeat("./", 127)
	shell := ExecEvent{UID: 1001, PID: 4100, PPID: 4000, Comm: "sh", Filename: cut(padding + "bin/sh")}
	lookalike := ExecEvent{UID: 1001, PID: 4101, PPID: 4000, Comm: "shellcheck", Filename: cut(padding[:len(padding)-2] + "shellcheck")}
	if checks.IsJavaChildCandidate(shell.Filename) || !checks.IsJavaChildCandidate(lookalike.Filename) {
		t.Fatalf("fixture paths %q and %q do not lose their names", shell.Filename, lookalike.Filename)
	}

	m := newJavaChildMonitor(make(chan alert.Finding, 1))
	m.observe(lookalike)
	m.observe(shell)
	if depth := m.queue.Snapshot(time.Now()).Depth; depth != 1 {
		t.Fatalf("queued %d starts, want only the shell", depth)
	}
	var judged []checks.JavaChildStart
	stubJavaChildInspect(t, func(s checks.JavaChildStart, _ func() string) *alert.Finding {
		judged = append(judged, s)
		return nil
	})
	work := <-m.queue.Items()
	work.Process(func(ev ExecEvent) {
		m.judge(context.Background(), newTestJavaChildCache(), ev, func(*alert.Finding, ExecEvent) {})
	})
	if len(judged) != 1 || judged[0].PID != 4100 || judged[0].Program != "sh" {
		t.Fatalf("judged %+v, want the shell named by the kernel", judged)
	}
}

func TestJavaChildQueuesAmbiguousTruncatedTool(t *testing.T) {
	m := newJavaChildMonitor(make(chan alert.Finding, 1))
	m.observe(ExecEvent{UID: 1001, PID: 4100, PPID: 4000, Comm: "inetutils-telne", Filename: strings.Repeat("/", execFilenameMax)})
	if got := m.queue.Snapshot(time.Now()).Depth; got != 1 {
		t.Fatalf("queued %d starts, want one for inspection", got)
	}
}

func TestJavaChildObserveDoesNotAllocate(t *testing.T) {
	m := newJavaChildMonitor(make(chan alert.Finding, 1))
	ev := ExecEvent{UID: 1001, PID: 42, PPID: 4000, Filename: "/usr/bin/dash (deleted)"}
	allocs := testing.AllocsPerRun(1000, func() {
		m.observe(ev)
		work := <-m.queue.Items()
		work.Ticket.Finish(time.Now())
	})
	if allocs != 0 {
		t.Fatalf("observe allocated %g times per start", allocs)
	}
}

// A start lost to a full queue degrades a health row instead of disappearing.
func TestJavaChildQueuePublished(t *testing.T) {
	m := newJavaChildMonitor(make(chan alert.Finding, 1))
	for i := 0; i < javaChildQueueSize+3; i++ {
		m.observe(ExecEvent{UID: 1001, PID: uint32(100 + i), PPID: 4000, Filename: "/bin/sh"})
	}
	d := &Daemon{}
	d.registerBackendQueues("bpf.execution", javaChildQueueBackend{m})
	got, ok := d.QueueStatuses()["bpf.execution.java_child"]
	if !ok {
		t.Fatal("java child queue was not published")
	}
	if got.DroppedTotal != 3 || got.Status != "degraded" || got.Capacity != javaChildQueueSize || javaChildQueueSize != 1024 {
		t.Fatalf("queue status = %+v, want 3 dropped starts, a degraded row and capacity 1024", got)
	}
}

type javaChildQueueBackend struct{ m *javaChildMonitor }

func (javaChildQueueBackend) Mode() string        { return "bpf" }
func (javaChildQueueBackend) EventCount() uint64  { return 0 }
func (javaChildQueueBackend) Run(context.Context) {}
func (b javaChildQueueBackend) QueueStatuses(now time.Time) map[string]queuehealth.Status {
	return b.m.queueStatuses(now)
}

func TestJavaChildWorkerJudgesQueuedStarts(t *testing.T) {
	alertCh := make(chan alert.Finding, 1)
	m := newJavaChildMonitor(alertCh)
	cache := newTestJavaChildCache()
	cache.PutFromExec(4000, 1, 1001, "java", "/usr/bin/java")
	var got atomic.Value
	stubJavaChildInspect(t, func(s checks.JavaChildStart, lookup func() string) *alert.Finding {
		got.Store(s)
		if exe := lookup(); exe != "/usr/bin/java" {
			t.Errorf("cache lookup = %q, want the JVM's cached executable", exe)
		}
		return &alert.Finding{Check: checks.JavaSpawnedShellCheck, Severity: alert.Warning, DedupKey: "uid:1001:shell"}
	})
	stop := m.start(context.Background(), cache, func(f *alert.Finding, ev ExecEvent) {
		f.Details = "attached " + ev.Comm
		f.Process = &processctx.ProcessContext{Account: "service", Cmdline: []string{"child arguments"}, Parent: &processctx.ProcessContext{Cmdline: []string{"parent arguments"}}}
	})
	t.Cleanup(stop)
	m.observe(ExecEvent{UID: 1001, PID: 4100, PPID: 4000, Comm: "sh", ParentComm: "http-nio-8080-e", Filename: "/bin/sh"})
	select {
	case f := <-alertCh:
		if f.Check != checks.JavaSpawnedShellCheck || f.Details != "attached sh" {
			t.Fatalf("finding = %+v, want the judged start with process context attached", f)
		}
		if f.Process == nil || f.Process.Parent == nil {
			t.Fatal("attached process chain missing")
		}
		if f.Process.Account != "" || len(f.Process.Cmdline) != 0 || len(f.Process.Parent.Cmdline) != 0 {
			t.Fatal("cache replaced the verified owner or reintroduced command arguments")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("queued start was not judged")
	}
	want := checks.JavaChildStart{PID: 4100, PPID: 4000, UID: 1001, Program: "/bin/sh", Comm: "sh", Thread: "http-nio-8080-e"}
	if s, _ := got.Load().(checks.JavaChildStart); s != want {
		t.Fatalf("judged %+v, want %+v", s, want)
	}
}

// Recent JDKs start each program through jspawnhelper, which then execs the
// target in the same process. Only the target is judged, with the JVM as its
// parent.
func TestJavaChildJspawnhelperThenTarget(t *testing.T) {
	m := newJavaChildMonitor(make(chan alert.Finding, 1))
	var mu sync.Mutex
	var judged []checks.JavaChildStart
	stubJavaChildInspect(t, func(s checks.JavaChildStart, _ func() string) *alert.Finding {
		mu.Lock()
		judged = append(judged, s)
		mu.Unlock()
		return nil
	})
	m.observe(ExecEvent{UID: 1001, PID: 4100, PPID: 4000, Comm: "jspawnhelper", Filename: "/usr/lib/jvm/java-17-openjdk/lib/jspawnhelper"})
	m.observe(ExecEvent{UID: 1001, PID: 4100, PPID: 4000, Comm: "sh", Filename: "/bin/sh"})
	stop := m.start(context.Background(), newTestJavaChildCache(), func(*alert.Finding, ExecEvent) {})
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(judged)
		mu.Unlock()
		if n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	stop()
	mu.Lock()
	defer mu.Unlock()
	if len(judged) != 1 || judged[0].Program != "/bin/sh" || judged[0].PPID != 4000 || judged[0].PID != 4100 {
		t.Fatalf("judged %+v, want only the target with the JVM as parent", judged)
	}
	if got := m.queue.Snapshot(time.Now()); got.DroppedTotal != 0 {
		t.Fatalf("queue = %+v, want nothing lost", got)
	}
}

// A shell loop must not flood the alert channel: one finding per key per
// interval, and only a delivered one uses the allowance.
func TestJavaChildWorkerCoalescesPerKey(t *testing.T) {
	alertCh := make(chan alert.Finding, 16)
	m := newJavaChildMonitor(alertCh)
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return clock }
	key := "uid:1001:shell"
	stubJavaChildInspect(t, func(s checks.JavaChildStart, _ func() string) *alert.Finding {
		return &alert.Finding{Check: checks.JavaSpawnedShellCheck, PID: s.PID, DedupKey: key}
	})
	judge := func(pid uint32) {
		m.judge(context.Background(), newTestJavaChildCache(), ExecEvent{UID: 1001, PID: pid, PPID: 4000, Filename: "/bin/sh"}, func(*alert.Finding, ExecEvent) {})
	}
	for pid := uint32(100); pid < 103; pid++ {
		judge(pid)
	}
	if len(alertCh) != 1 {
		t.Fatalf("delivered %d findings for one key, want 1", len(alertCh))
	}
	key = "uid:1001:payload"
	judge(103)
	if len(alertCh) != 2 {
		t.Fatalf("delivered %d findings, want the second key too", len(alertCh))
	}
	key = "uid:1001:shell"
	clock = clock.Add(javaChildEmitInterval - time.Second)
	judge(104)
	if len(alertCh) != 2 {
		t.Fatalf("delivered %d findings inside the interval, want 2", len(alertCh))
	}
	clock = clock.Add(time.Second)
	judge(105)
	if len(alertCh) != 3 || javaChildEmitInterval != 10*time.Minute {
		t.Fatalf("delivered %d findings after the interval %s, want 3", len(alertCh), javaChildEmitInterval)
	}
	if _, stale := m.last["uid:1001:payload"]; stale {
		t.Error("expired account key retained")
	}
	pids := []int{}
	for len(alertCh) > 0 {
		pids = append(pids, (<-alertCh).PID)
	}
	if pids[0] != 100 || pids[1] != 103 || pids[2] != 105 {
		t.Fatalf("delivered PIDs %v, want 100, 103 and 105", pids)
	}
}

func TestJavaChildFullChannelKeepsAllowance(t *testing.T) {
	alertCh := make(chan alert.Finding, 1)
	alertCh <- alert.Finding{Check: "other"}
	m := newJavaChildMonitor(alertCh)
	stubJavaChildInspect(t, func(s checks.JavaChildStart, _ func() string) *alert.Finding {
		return &alert.Finding{Check: checks.JavaSpawnedShellCheck, PID: s.PID, DedupKey: "uid:1001:tool:curl"}
	})
	judge := func(pid uint32) {
		m.judge(context.Background(), newTestJavaChildCache(), ExecEvent{UID: 1001, PID: pid, PPID: 4000, Filename: "/usr/bin/curl"}, func(*alert.Finding, ExecEvent) {})
	}
	tracker := queuehealth.New(1, time.Minute)
	t.Cleanup(alert.RegisterQueue(alertCh, tracker))
	logs := captureCSMLog(t)
	judge(100)
	if output := logs(); output != "" {
		t.Errorf("logged a dropped start: %s", output)
	}
	if got := tracker.Snapshot(time.Now()).DroppedTotal; got != 1 {
		t.Errorf("ingest lost %d findings, want 1", got)
	}
	if f := <-alertCh; f.Check != "other" {
		t.Fatalf("channel held %+v", f)
	}
	judge(101)
	select {
	case f := <-alertCh:
		if f.PID != 101 {
			t.Fatalf("delivered %+v, want the next start", f)
		}
	default:
		t.Fatal("a dropped finding used up its key's allowance")
	}
}

// Stopping accounts for every start: each one was judged or is counted as
// lost, and nothing is left waiting or running.
func TestJavaChildStopAccountsForPendingStarts(t *testing.T) {
	m := newJavaChildMonitor(make(chan alert.Finding, 8))
	var judged atomic.Int64
	release := make(chan struct{})
	stubJavaChildInspect(t, func(checks.JavaChildStart, func() string) *alert.Finding {
		if judged.Add(1) == 1 {
			<-release
		}
		return nil
	})
	stop := m.start(context.Background(), newTestJavaChildCache(), func(*alert.Finding, ExecEvent) {})
	const starts = 4
	for i := 0; i < starts; i++ {
		m.observe(ExecEvent{UID: 1001, PID: uint32(200 + i), PPID: 4000, Filename: "/bin/sh"})
	}
	deadline := time.Now().Add(5 * time.Second)
	for judged.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	stopped := make(chan struct{})
	go func() {
		stop()
		close(stopped)
	}()
	close(release)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("stop did not return")
	}
	status := m.queue.Snapshot(time.Now())
	if status.Depth != 0 || status.InFlight != 0 {
		t.Fatalf("queue after stop = %+v, want nothing waiting or running", status)
	}
	if got := uint64(judged.Load()) + status.DroppedTotal; got != starts {
		t.Fatalf("judged %d + dropped %d = %d, want %d", judged.Load(), status.DroppedTotal, got, starts)
	}
}

func TestJavaChildCountsFindingLostAtShutdown(t *testing.T) {
	alertCh := make(chan alert.Finding, 1)
	m := newJavaChildMonitor(alertCh)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stubJavaChildInspect(t, func(checks.JavaChildStart, func() string) *alert.Finding {
		cancel()
		return &alert.Finding{Check: checks.JavaSpawnedShellCheck, Severity: alert.High, DedupKey: "uid:1001:payload"}
	})
	m.observe(ExecEvent{UID: 1001, PID: 42, PPID: 4000, Filename: "/bin/sh"})
	m.run(ctx, newTestJavaChildCache(), func(*alert.Finding, ExecEvent) {})
	if len(alertCh) != 0 {
		t.Fatal("published a finding after shutdown")
	}
	if got := m.queue.Snapshot(time.Now()); got.DroppedTotal != 1 || got.Depth != 0 || got.InFlight != 0 {
		t.Fatalf("lost finding was not accounted: %+v", got)
	}
}

// Hosts without the live exec monitor judge running processes at each poll.
func TestExecPollerEmitsJavaSpawnedShells(t *testing.T) {
	old := checkJavaSpawnedShells
	checkJavaSpawnedShells = func(context.Context, *config.Config, *state.Store) []alert.Finding {
		return []alert.Finding{{Check: checks.JavaSpawnedShellCheck, Severity: alert.Warning, DedupKey: "uid:1001:shell"}}
	}
	cfg := &config.Config{}
	cfg.Detection.ExecMonitorPollInterval = 10 * time.Millisecond
	alertCh := make(chan alert.Finding, 64)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		newExecPoller(cfg, alertCh).Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		checkJavaSpawnedShells = old
	})
	deadline := time.After(10 * time.Second)
	for {
		select {
		case f := <-alertCh:
			if f.Check == checks.JavaSpawnedShellCheck {
				return
			}
		case <-deadline:
			t.Fatal("poller did not emit the java finding")
		}
	}
}
