//go:build linux && bpf

package daemon

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/alert"
	bpfprog "github.com/pidginhost/csm/internal/daemon/placement_bpfprog"
	"github.com/pidginhost/csm/internal/queuehealth"
)

// fakePlacementSource stands in for the ring reader: a bounded queue that
// drops when full and closes when its context ends, like bpf.Reader.
type fakePlacementSource struct {
	q      *queuehealth.Channel[PlacementRawEvent]
	errs   chan error
	done   chan struct{}
	onDrop func(PlacementRawEvent)
}

// send queues raw as the ring reader does: a full queue hands it to the
// drop hook.
func (f *fakePlacementSource) send(raw PlacementRawEvent) bool {
	if f.q.TrySend(raw) {
		return true
	}
	if f.onDrop != nil {
		f.onDrop(raw)
	}
	return false
}

func (f *fakePlacementSource) OnDrop(fn func(PlacementRawEvent)) { f.onDrop = fn }

func newFakePlacementSource(capacity int) *fakePlacementSource {
	return &fakePlacementSource{q: queuehealth.NewChannel[PlacementRawEvent](capacity, time.Minute), errs: make(chan error), done: make(chan struct{})}
}

func (f *fakePlacementSource) Start(ctx context.Context) func() {
	go func() {
		<-ctx.Done()
		f.q.Close()
		close(f.errs)
		close(f.done)
	}()
	return func() {
		<-f.done
		f.q.DiscardPending()
	}
}

func (f *fakePlacementSource) Events() <-chan queuehealth.Work[PlacementRawEvent] { return f.q.Items() }
func (f *fakePlacementSource) Errors() <-chan error                               { return f.errs }
func (f *fakePlacementSource) QueueStatuses(now time.Time) map[string]queuehealth.Status {
	return map[string]queuehealth.Status{"output": f.q.Snapshot(now)}
}

func startFakePlacementBackend(t *testing.T, capacity int, handle func(placementEvent)) (*placementBPF, *fakePlacementSource, chan alert.Finding) {
	t.Helper()
	alerts := make(chan alert.Finding, 16)
	src := newFakePlacementSource(capacity)
	p := &placementBPF{
		objs:       &bpfprog.PlacementObjects{},
		source:     src,
		fm:         placementTestMonitor(alerts),
		handle:     handle,
		mounts:     []mountEntry{{Dev: unix.Mkdev(259, 3), Root: "/", MountPoint: "/home"}},
		roots:      indexPlacementRoots([]watchRootMark{{path: "/home"}}, true),
		unresolved: queuehealth.New(0, time.Minute),
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { p.Run(ctx); close(stopped) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			t.Error("Run did not return after cancel")
		}
	})
	return p, src, alerts
}

func placedRaw(name string) PlacementRawEvent {
	return PlacementRawEvent{Kind: 1, PID: 7, Dev: kernelDeviceID(unix.Mkdev(259, 3)), Ino: 11, Components: []string{name, "user"}}
}

// Two whole mounts of one device can have different admission rules and
// different overmounts. Each location needs its own placement check.
func TestPlacementBPFChecksEveryWholeMount(t *testing.T) {
	handled := make(chan placementEvent, 2)
	p, src, _ := startFakePlacementBackend(t, 4, func(ev placementEvent) { handled <- ev })
	p.mounts = append(p.mounts, mountEntry{Dev: p.mounts[0].Dev, Root: "/", MountPoint: "/srv/sites"})
	p.roots = indexPlacementRoots([]watchRootMark{{path: "/home"}, {path: "/srv/sites"}}, true)
	raw := placedRaw("x.php")
	raw.At = time.Now()
	src.q.TrySend(raw)
	var paths []string
	for range 2 {
		select {
		case ev := <-handled:
			if ev.Ino != raw.Ino || ev.PID != int32(raw.PID) || ev.At != raw.At {
				t.Fatalf("alias changed placement identity: %+v", ev)
			}
			paths = append(paths, ev.Path)
		case <-time.After(5 * time.Second):
			t.Fatalf("handled %v, want both whole mounts", paths)
		}
	}
	slices.Sort(paths)
	if want := []string{"/home/user/x.php", "/srv/sites/user/x.php"}; !slices.Equal(paths, want) {
		t.Fatalf("handled %v, want %v", paths, want)
	}
	if p.EventCount() != 1 {
		t.Fatalf("one kernel event counted %d times", p.EventCount())
	}
	p.recoverDropped(raw)
	p.fm.reconcileMu.Lock()
	defer p.fm.reconcileMu.Unlock()
	for _, dir := range []string{"/home/user", "/srv/sites/user"} {
		if work, ok := p.fm.reconcileDirs[dir]; !ok || !work.placements {
			t.Errorf("dropped placement has no recovery for %s", dir)
		}
	}
}

// With sites on the root disk the filter passes every rename on that disk.
// One the watched mounts do not show costs neither a worker nor a loss count.
func TestPlacementBPFIgnoresPlacementsOutsideItsMounts(t *testing.T) {
	p, _, alerts := startFakePlacementBackend(t, 4, func(placementEvent) {})
	p.mounts = []mountEntry{{Dev: unix.Mkdev(259, 3), Root: "/home", MountPoint: "/home"}}
	raw := placedRaw("")
	raw.Components = []string{"ibdata1", "mysql", "lib", "var"}
	if got := p.resolve(raw); len(got) != 0 {
		t.Errorf("placement outside the mounts handled as %+v", got)
	}
	raw.Components = []string{"x.php", "user", "home"}
	if got := p.resolve(raw); len(got) != 1 || got[0].Path != "/home/user/x.php" {
		t.Errorf("placement inside the mount handled as %+v", got)
	}
	if lost := p.QueueStatuses(time.Now())["unresolved"].DroppedTotal; lost != 0 {
		t.Errorf("%d placements outside the mounts counted as unresolved", lost)
	}
	if found := unresolvedPlacementFindings(t, alerts); len(found) != 0 {
		t.Errorf("placement outside the mounts reported: %+v", found)
	}
}

// A rename flood must not grow goroutines or stall the ring reader: at most
// placementWorkers handlers run, the queue holds its capacity, and the rest
// is dropped and counted.
func TestPlacementWorkersAreBoundedAndOverflowIsCounted(t *testing.T) {
	entered := make(chan placementEvent, 64)
	gate := make(chan struct{})
	p, src, _ := startFakePlacementBackend(t, 2, func(ev placementEvent) {
		entered <- ev
		<-gate
	})
	defer close(gate)
	if !src.q.TrySend(placedRaw("first.php")) {
		t.Fatal("empty queue refused an event")
	}
	select {
	case ev := <-entered:
		want := placementEvent{Path: "/home/user/first.php", Dev: unix.Mkdev(259, 3), Ino: 11, PID: 7, Kind: placementRename}
		ev.At = time.Time{}
		if ev != want {
			t.Fatalf("handled %+v, want %+v", ev, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("event never reached a worker")
	}
	for range placementWorkers - 1 {
		src.q.TrySend(placedRaw("busy.php"))
		<-entered
	}
	// Every worker is blocked; two more fit the queue, the next is dropped.
	for i := range 3 {
		if sent := src.q.TrySend(placedRaw("queued.php")); sent != (i < 2) {
			t.Fatalf("send %d accepted=%v", i, sent)
		}
	}
	select {
	case ev := <-entered:
		t.Fatalf("a handler beyond the worker bound ran: %+v", ev)
	case <-time.After(100 * time.Millisecond):
	}
	if out := p.QueueStatuses(time.Now())["output"]; out.DroppedTotal != 1 || out.Depth != 2 || out.InFlight != placementWorkers {
		t.Fatalf("output queue status %+v, want 1 dropped, 2 waiting, %d running", out, placementWorkers)
	}
}

func TestPlacementWorkerSurvivesHandlerPanic(t *testing.T) {
	handled := make(chan string, 4)
	_, src, alerts := startFakePlacementBackend(t, 4, func(ev placementEvent) {
		if strings.HasSuffix(ev.Path, "boom.php") {
			panic("crafted placement")
		}
		handled <- ev.Path
	})
	src.q.TrySend(placedRaw("boom.php"))
	src.q.TrySend(placedRaw("after.php"))
	select {
	case path := <-handled:
		if path != "/home/user/after.php" {
			t.Fatalf("handled %s", path)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("placement after a panic was never handled")
	}
	deadline := time.After(5 * time.Second)
	for {
		select {
		case f := <-alerts:
			if f.Check == "realtime_scanner_panic" && f.FilePath == "/home/user/boom.php" {
				return
			}
		case <-deadline:
			t.Fatal("panic was not reported")
		}
	}
}

func TestUnresolvedPlacementIsCountedAndNotHandled(t *testing.T) {
	handled := make(chan placementEvent, 1)
	p, src, alerts := startFakePlacementBackend(t, 4, func(ev placementEvent) { handled <- ev })
	raw := placedRaw("deep.php")
	raw.Truncated = true
	src.q.TrySend(raw)
	deadline := time.After(5 * time.Second)
	for p.QueueStatuses(time.Now())["unresolved"].DroppedTotal != 1 {
		select {
		case <-deadline:
			t.Fatalf("unresolved placement not counted: %+v", p.QueueStatuses(time.Now()))
		case <-time.After(10 * time.Millisecond):
		}
	}
	select {
	case ev := <-handled:
		t.Fatalf("truncated placement handled as %+v", ev)
	default:
	}
	if found := unresolvedPlacementFindings(t, alerts); len(found) != 1 {
		t.Fatalf("unresolved findings %+v, want one", found)
	}
}

// A worker may reach an event long after the ring delivered it. The event
// keeps the time it was read, which restore detection compares with the
// placing process's start time.
func TestPlacementKeepsTheRingReadTime(t *testing.T) {
	handled := make(chan placementEvent, 1)
	_, src, _ := startFakePlacementBackend(t, 4, func(ev placementEvent) { handled <- ev })
	raw := placedRaw("late.php")
	raw.At = time.Now().Add(-time.Hour)
	src.q.TrySend(raw)
	select {
	case ev := <-handled:
		if !ev.At.Equal(raw.At) {
			t.Fatalf("handled at %v, want the read time %v", ev.At, raw.At)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("event never reached a worker")
	}
}

// A rename flood fills the output queue. Placements it refuses go to overflow
// recovery instead of being lost: a file's directory is rescanned in
// placement mode, a moved-in directory is queued for its walk.
func TestPlacementBPFFullOutputQueueRecoversPlacements(t *testing.T) {
	entered := make(chan placementEvent, placementWorkers)
	gate := make(chan struct{})
	p, src, _ := startFakePlacementBackend(t, 1, func(ev placementEvent) {
		entered <- ev
		<-gate
	})
	defer close(gate)
	for range placementWorkers {
		src.send(placedRaw("busy.php"))
		<-entered
	}
	if !src.send(placedRaw("queued.php")) {
		t.Fatal("empty queue refused an event")
	}
	file := placedRaw("dropped.php")
	file.Components = []string{"dropped.php", "site", "user"}
	dir := placedRaw("plugin")
	dir.IsDir, dir.Ino, dir.Components = true, 12, []string{"plugin", "plugins", "user"}
	if src.send(file) || src.send(dir) {
		t.Fatal("full queue accepted an event")
	}
	p.fm.reconcileMu.Lock()
	work, recorded := p.fm.reconcileDirs["/home/user/site"]
	p.fm.reconcileMu.Unlock()
	if !recorded || !work.placements {
		t.Fatalf("dropped file's directory recorded=%v placements=%v, want a placement rescan", recorded, work.placements)
	}
	p.fm.placedDirMu.Lock()
	walks := slices.Clone(p.fm.placedDirs)
	p.fm.placedDirMu.Unlock()
	if len(walks) != 1 || walks[0].path != "/home/user/plugins/plugin" || walks[0].ino != 12 {
		t.Fatalf("queued walks %+v, want the dropped directory", walks)
	}
	if out := p.QueueStatuses(time.Now())["output"]; out.DroppedTotal != 2 {
		t.Fatalf("output queue status %+v, want both drops counted", out)
	}
}

// The kernel filter is per device, so a full queue also refuses renames far
// from any watch root. Recovery room is for the watched trees: a file inside
// one, a directory inside one, or a directory that holds one.
func TestPlacementBPFRecoversOnlyWithinWatchRoots(t *testing.T) {
	p, _, _ := startFakePlacementBackend(t, 4, func(placementEvent) {})
	p.mounts = []mountEntry{{Dev: unix.Mkdev(259, 3), Root: "/", MountPoint: "/"}}
	p.roots = indexPlacementRoots([]watchRootMark{{path: "/home"}, {path: "/srv/sites/shop"}}, true)
	dropped := func(isDir bool, leafFirst ...string) {
		raw := placedRaw("")
		raw.IsDir, raw.Components = isDir, leafFirst
		p.recoverDropped(raw)
	}
	dropped(false, "x.php", "site", "user", "home")
	dropped(false, "ibdata1", "mysql", "lib", "var")
	dropped(false, "x.php", "user", "home2")
	dropped(true, "plugin", "user", "home")
	dropped(true, "input", "spool", "var")
	dropped(true, "sites", "srv")

	p.fm.reconcileMu.Lock()
	var rescans []string
	for dir := range p.fm.reconcileDirs {
		rescans = append(rescans, dir)
	}
	p.fm.reconcileMu.Unlock()
	if want := []string{"/home/user/site"}; !slices.Equal(rescans, want) {
		t.Errorf("directories queued for a rescan %v, want %v", rescans, want)
	}
	p.fm.placedDirMu.Lock()
	var walks []string
	for _, dir := range p.fm.placedDirs {
		walks = append(walks, dir.path)
	}
	p.fm.placedDirMu.Unlock()
	if want := []string{"/home/user/plugin", "/srv/sites"}; !slices.Equal(walks, want) {
		t.Errorf("directories queued for a walk %v, want %v", walks, want)
	}
}

// A moved directory costs a walk and a slot in the bounded walk queue, so one
// far from every watch root is dropped. Files keep whole-device coverage, the
// same as writes.
func TestPlacementBPFWalksOnlyDirectoriesWithinWatchRoots(t *testing.T) {
	p, _, _ := startFakePlacementBackend(t, 4, func(placementEvent) {})
	p.mounts = []mountEntry{{Dev: unix.Mkdev(259, 3), Root: "/", MountPoint: "/"}}
	p.roots = indexPlacementRoots([]watchRootMark{{path: "/home"}, {path: "/srv/sites/shop"}}, true)
	for _, tc := range []struct {
		isDir     bool
		leafFirst []string
		want      []string
	}{
		{true, []string{"backup.2", "backup"}, nil},
		{true, []string{"home2"}, nil},
		{true, []string{"plugin", "user", "home"}, []string{"/home/user/plugin"}},
		{true, []string{"shop", "sites", "srv"}, []string{"/srv/sites/shop"}},
		{true, []string{"sites", "srv"}, []string{"/srv/sites"}},
		{false, []string{"x.php", "www", "var"}, []string{"/var/www/x.php"}},
	} {
		raw := placedRaw("")
		raw.IsDir, raw.Components = tc.isDir, tc.leafFirst
		var got []string
		for _, ev := range p.resolve(raw) {
			got = append(got, ev.Path)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("isDir=%v %v handled as %v, want %v", tc.isDir, tc.leafFirst, got, tc.want)
		}
	}
	if lost := p.QueueStatuses(time.Now())["unresolved"].DroppedTotal; lost != 0 {
		t.Errorf("%d directories outside the roots counted as unresolved", lost)
	}
}
