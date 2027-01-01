//go:build linux && bpf

package daemon

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/queuehealth"
)

func sensitiveTargets(paths []string) (map[fileid]string, []string) {
	return new(sensitiveFileBPF).watchTargets(paths, true)
}

func TestSensitiveTargetsHookRegularFilesOnly(t *testing.T) {
	dir := t.TempDir()
	unit := filepath.Join(dir, "unit")
	if err := os.WriteFile(unit, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	enabled, masked := filepath.Join(dir, "enabled"), filepath.Join(dir, "masked")
	for link, target := range map[string]string{enabled: unit, masked: "/dev/null"} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	hooked, present := sensitiveTargets([]string{masked, enabled, filepath.Join(dir, "missing")})
	if want := []string{masked, enabled}; !slices.Equal(present, want) {
		t.Errorf("present = %v, want %v", present, want)
	}
	// A write to an enabled unit is reported for the unit, not for its link.
	for _, order := range [][]string{{unit, enabled}, {enabled, unit}} {
		if targets, _ := sensitiveTargets(order); len(targets) != 1 || !slices.Contains(slices.Collect(maps.Values(targets)), unit) {
			t.Errorf("%v: hooked = %v, want only %s", order, targets, unit)
		}
	}
	if len(hooked) != 1 || !slices.Contains(slices.Collect(maps.Values(hooked)), enabled) {
		t.Errorf("hooked = %v, want only %s", hooked, enabled)
	}
}

func TestSensitiveTargetsKeepDanglingLinks(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "disabled.service")
	if err := os.Symlink("missing", link); err != nil {
		t.Fatal(err)
	}
	hooks, present := sensitiveTargets([]string{link})
	if len(hooks) != 0 || !slices.Equal(present, []string{link}) {
		t.Fatalf("hooks %v, present %v", hooks, present)
	}
}

func TestSensitiveRootWriteSettlesOnce(t *testing.T) {
	for _, oversized := range []bool{false, true} {
		s, ev, alerts, path := sensitiveBurstFixture(t, 5)
		unit := filepath.Join(t.TempDir(), "etc/systemd/system/x.service")
		if err := os.MkdirAll(filepath.Dir(unit), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path, unit); err != nil {
			t.Fatal(err)
		}
		s.paths[fileid{Dev: ev.Dev, Ino: ev.Ino}] = unit
		s.digests, _ = checks.NextSensitiveDigests(nil, []string{unit})
		writes := sensitiveWrites{}
		s.receive(writes, ev)
		if err := os.WriteFile(unit, []byte("finished"), 0600); err != nil {
			t.Fatal(err)
		}
		if oversized {
			if err := os.Truncate(unit, 17<<20); err != nil {
				t.Fatal(err)
			}
		}
		writes.settle(s.reportWrite)
		s.digests = s.refreshDigests([]string{unit}, true)
		if len(alerts) != 1 {
			t.Errorf("oversized=%v, got %d findings for one write", oversized, len(alerts))
			continue
		}
		f := <-alerts
		if !strings.Contains(f.Details, "PID:") || oversized != strings.Contains(f.Message, "too large") {
			t.Errorf("unexpected finding %+v", f)
		}
	}
}

func TestSensitiveRootWatchWithoutStore(t *testing.T) {
	s, alerts := sharedFileMonitor(t, 2)
	s.store = nil
	path := filepath.Join(t.TempDir(), "etc/crontab")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.digests = s.refreshDigests([]string{path}, false)
	if len(alerts) != 0 {
		t.Fatal("first inventory reported existing files without a store")
	}
	if err := os.WriteFile(path, []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.refreshDigests([]string{path}, true)
	if len(alerts) != 1 || (<-alerts).FilePath != path {
		t.Fatal("missing change after the initial inventory")
	}
}

func TestSensitiveRootWatchRestart(t *testing.T) {
	s, alerts := sharedFileMonitor(t, 5)
	unit := filepath.Join(t.TempDir(), "etc/systemd/system/x.service")
	if err := os.MkdirAll(filepath.Dir(unit), 0755); err != nil {
		t.Fatal(err)
	}
	write := func(content string) {
		if err := os.WriteFile(unit, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("existing")
	paths := []string{unit}
	s.digests = s.refreshDigests(paths, false)
	if len(alerts) != 0 {
		t.Fatal("first inventory reported existing files")
	}
	write("changed while stopped")
	s.digests = nil
	s.digests = s.refreshDigests(paths, false)
	if len(alerts) != 1 {
		t.Fatalf("restart got %d alerts, want one", len(alerts))
	}
	<-alerts
	write("live")
	s.paths, _ = sensitiveTargets(paths)
	for id := range s.paths {
		s.reportWrite(located(s, SensitiveFileEvent{PID: 1 << 30, Dev: id.Dev, Ino: id.Ino}), checks.SensitiveWrite{}, true)
	}
	s.digests = nil
	s.liveReported = nil
	s.digests = s.refreshDigests(paths, false)
	if len(alerts) != 1 || !strings.Contains((<-alerts).Details, "PID:") {
		t.Fatal("did not preserve the delivered live write across restart")
	}
}

func TestSensitiveRootWatchLateEventAndReversion(t *testing.T) {
	s, alerts := sharedFileMonitor(t, 6)
	unit := filepath.Join(t.TempDir(), "etc/systemd/system/x.service")
	if err := os.MkdirAll(filepath.Dir(unit), 0755); err != nil {
		t.Fatal(err)
	}
	write := func(content string) {
		if err := os.WriteFile(unit, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("existing")
	paths := []string{unit}
	s.digests = s.refreshDigests(paths, false)
	s.paths, _ = sensitiveTargets(paths)
	write("after")
	ev := rootWriteEvent(t, s.paths)
	s.settleWrites(waitingWrites(t, ev, ev), sensitiveWrites{})
	s.digests = s.refreshDigests(paths, true)
	if s.EventCount() != 2 || len(alerts) != 1 {
		t.Fatalf("%d events and %d findings, want two events folded into one finding", s.EventCount(), len(alerts))
	}
	write("live")
	s.reportWrite(located(s, ev), checks.SensitiveWrite{}, true)
	if len(alerts) != 2 {
		t.Error("missing live write")
	}
	write("after")
	s.digests = s.refreshDigests(paths, true)
	if len(alerts) != 3 || s.digests[unit].ContentDigest == "" {
		t.Error("missing reversion")
	}
}

func rootWriteEvent(t *testing.T, paths map[fileid]string) SensitiveFileEvent {
	t.Helper()
	if len(paths) != 1 {
		t.Fatalf("got %d hooks, want one", len(paths))
	}
	id := slices.Collect(maps.Keys(paths))[0]
	return SensitiveFileEvent{PID: 1 << 30, Dev: id.Dev, Ino: id.Ino, Comm: "writer"}
}

func TestSensitiveRootWritesAcrossRefresh(t *testing.T) {
	s, alerts := sharedFileMonitor(t, 3)
	path := filepath.Join(t.TempDir(), "etc/crontab")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	paths := []string{path}
	s.digests = s.refreshDigests(paths, false)
	s.paths, _ = sensitiveTargets(paths)
	old := rootWriteEvent(t, s.paths)
	old.UID = 1000
	// The reader queues the old inode after the pre-refresh drain. The
	// replacement is hooked before the refresh finishes hashing the files.
	if err := os.WriteFile(path+".new", []byte("second"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
	next, present := sensitiveTargets(paths)
	current := rootWriteEvent(t, next)
	events := waitingWrites(t, old, old, current, current)
	for range cap(alerts) {
		alerts <- alert.Finding{}
	}
	before := s.digests[path]
	s.publishAndCompare(next, present)
	if s.digests[path] != before {
		t.Fatal("refresh adopted an undelivered change")
	}
	for range cap(alerts) {
		<-alerts
	}
	writes := sensitiveWrites{}
	s.settleWrites(events, writes)
	s.finishWrites(writes)
	s.digests = s.refreshDigests(present, true)
	if len(alerts) != 2 || s.EventCount() != 4 || len(s.pending) != 0 {
		t.Fatalf("got %d findings, %d events, %d pending, want one live finding per inode", len(alerts), s.EventCount(), len(s.pending))
	}
	got := map[bool]alert.Finding{}
	for range 2 {
		f := <-alerts
		got[strings.Contains(f.Message, "uid=1000")] = f
	}
	if f := got[true]; f.FilePath != path || f.Severity != alert.Critical || strings.Contains(f.DedupKey, "content=") {
		t.Errorf("old inode should identify its writer without replacement content: %+v", f)
	}
	want, _ := checks.NextSensitiveDigests(nil, paths)
	if f := got[false]; f.FilePath != path || !strings.Contains(f.Message, "uid=0") || !strings.Contains(f.DedupKey, "content="+want[path].ContentDigest) || s.digests[path] != want[path] {
		t.Errorf("current inode should report the new content: %+v", f)
	}
}

func TestSensitiveRootNewPathWithPendingWrite(t *testing.T) {
	s, alerts := sharedFileMonitor(t, 1)
	s.digests = s.refreshDigests(nil, false)
	path := filepath.Join(t.TempDir(), "etc/crontab")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	paths := []string{path}
	alerts <- alert.Finding{}
	next, present := sensitiveTargets(paths)
	s.publishAndCompare(next, present)
	ev := rootWriteEvent(t, next)
	s.settleWrites(waitingWrites(t, ev), sensitiveWrites{})
	// The alert queue frees up after the live retry, before the next diff.
	<-alerts
	s.digests = s.refreshDigests(present, true)
	if _, adopted := s.digests[path]; adopted || len(alerts) != 0 || len(s.pending) != 1 {
		t.Fatal("refresh reported or adopted a new file whose live finding was pending")
	}
	s.retryWrites()
	s.digests = s.refreshDigests(present, true)
	if len(alerts) != 1 || !strings.Contains((<-alerts).Details, "PID:") || len(s.pending) != 0 || s.digests[path].ContentDigest == "" {
		t.Fatal("missing live finding or reference after retry")
	}
}

func TestSensitiveRootWatchParked(t *testing.T) {
	s, alerts := sharedFileMonitor(t, 1)
	path := filepath.Join(t.TempDir(), "etc/crontab")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	paths := []string{path}
	s.digests = s.refreshDigests(paths, false)
	s.paths, _ = sensitiveTargets(paths)
	if err := os.WriteFile(path, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	alerts <- alert.Finding{}
	ev := rootWriteEvent(t, s.paths)
	writes := sensitiveWrites{}
	s.settleWrites(waitingWrites(t, ev, ev), writes)
	s.receive(writes, ev)
	s.finishWrites(writes)
	<-alerts
	parked, err := s.store.TakePendingFindings()
	if err != nil || len(parked) != 2 || parked[0].FilePath != path || parked[1].FilePath != path {
		t.Fatalf("parked %v, error %v", parked, err)
	}
	if parked[0].Key() == parked[1].Key() {
		t.Fatal("replay would collapse two separate writes to the same content")
	}
	s.digests = nil
	s.digests = s.refreshDigests(paths, false)
	if len(alerts) != 0 {
		t.Fatal("restart repeated the parked change")
	}
}

// A write that is undone before the file settles was still a write: whatever
// started in between has read the other content.
func TestSensitiveRootWriteUndoneAtOnceIsReported(t *testing.T) {
	s, alerts := sharedFileMonitor(t, 6)
	path := filepath.Join(t.TempDir(), "etc/ld.so.preload")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	write := func(content string) {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("/opt/a.so\n")
	paths := []string{path}
	s.digests = s.refreshDigests(paths, false)
	s.paths, _ = sensitiveTargets(paths)
	undone := func(before string) {
		t.Helper()
		for id := range s.paths {
			writes := sensitiveWrites{}
			write("/tmp/x.so\n")
			s.receive(writes, SensitiveFileEvent{PID: 1 << 30, Dev: id.Dev, Ino: id.Ino})
			write(before)
			writes.settle(s.reportWrite)
		}
	}
	undone("/opt/a.so\n")
	if len(alerts) != 1 {
		t.Fatalf("%d findings, want one for the write", len(alerts))
	}
	// Neither does a refresh that reported something else excuse one, nor a
	// file that looks the same again.
	write("/opt/b.so\n")
	s.digests = s.refreshDigests(paths, true)
	undone("/opt/b.so\n")
	if len(alerts) != 3 {
		t.Errorf("%d findings, want the change and one more write", len(alerts))
	}
}

// Only the live event knows that somebody else than root wrote the file.
func TestSensitiveWriteByAnotherUserIsReportedBesideTheRefresh(t *testing.T) {
	s, alerts := sharedFileMonitor(t, 6)
	path := filepath.Join(t.TempDir(), "etc/ld.so.preload")
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	for i, content := range []string{"/opt/a.so\n", "/opt/b.so\n"} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		s.digests = s.refreshDigests([]string{path}, i > 0)
	}
	s.paths, _ = sensitiveTargets([]string{path})
	for id := range s.paths {
		s.settleWrites(waitingWrites(t, SensitiveFileEvent{UID: 1000, PID: 1 << 30, Dev: id.Dev, Ino: id.Ino}), sensitiveWrites{})
	}
	if len(alerts) != 2 {
		t.Fatalf("%d findings, want the refresh and the live one", len(alerts))
	}
	<-alerts
	if f := <-alerts; f.Severity != alert.Critical || !strings.Contains(f.Message, "uid=1000") {
		t.Errorf("finding = %+v, want a Critical one that names the user", f)
	}
}

// waitingWrites is an event queue that holds the given events.
// publishAndCompare finishes a refresh in the order refreshPaths does.
func (s *sensitiveFileBPF) publishAndCompare(next map[fileid]string, present []string) {
	s.resolveReplacements(true)
	s.publishWatchset(next)
	s.digests = s.compareDigests(present, true)
}

func waitingWrites(t *testing.T, events ...SensitiveFileEvent) <-chan queuehealth.Work[SensitiveFileEvent] {
	t.Helper()
	queue := queuehealth.NewChannel[SensitiveFileEvent](len(events)+1, time.Minute)
	for _, ev := range events {
		if !queue.TrySend(ev) {
			t.Fatal("the event queue is full")
		}
	}
	return queue.Items()
}

// located gives ev the path it would have been received with.
func located(s *sensitiveFileBPF, ev SensitiveFileEvent) SensitiveFileEvent {
	ev.Path = s.eventPath(ev)
	return ev
}
