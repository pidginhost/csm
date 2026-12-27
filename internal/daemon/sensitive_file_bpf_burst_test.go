//go:build linux && bpf

package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/state"
)

// A cron file written in thousands of pieces gives the first write and the
// finished file, and the refresh diff knows the finished file was reported.
func TestSensitiveFileBPFReportsABurstTwice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cron.d", "job")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	var st syscall.Stat_t
	if err = syscall.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	id := fileid{Dev: kernelDeviceID(uint64(st.Dev)), Ino: st.Ino}
	alerts := make(chan alert.Finding, 16)
	s := &sensitiveFileBPF{alertCh: alerts, paths: map[fileid]string{id: path}, liveReported: map[string]checks.SensitiveFileState{}}
	ev := SensitiveFileEvent{PID: 1 << 30, Dev: id.Dev, Ino: id.Ino, Comm: "sh"}
	writes := sensitiveWrites{}
	for i := range 5000 {
		if _, err = fmt.Fprintf(file, "# %d\n", i); err != nil {
			t.Fatal(err)
		}
		s.receive(writes, ev)
		if i%1000 == 999 {
			writes.flush(s.reportWrite)
		}
	}
	writes.settle(s.reportWrite)
	if len(alerts) != 2 {
		t.Fatalf("findings = %d, want the first write and the finished file", len(alerts))
	}
	first, last := <-alerts, <-alerts
	state, _ := checks.NextSensitiveDigests(nil, []string{path})
	if first.DedupKey == last.DedupKey || !strings.Contains(last.DedupKey, "content=") || s.liveReported[path] != state[path] {
		t.Fatalf("the last finding does not carry the finished file: %q, %+v", last.DedupKey, s.liveReported[path])
	}
}

func sensitiveBurstFixture(t *testing.T, capacity int) (*sensitiveFileBPF, SensitiveFileEvent, chan alert.Finding, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cron.d", "job")
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("# initial\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	id := fileid{Dev: kernelDeviceID(uint64(st.Dev)), Ino: st.Ino}
	alerts := make(chan alert.Finding, capacity)
	initial, _ := checks.NextSensitiveDigests(nil, []string{path})
	s := &sensitiveFileBPF{alertCh: alerts, paths: map[fileid]string{id: path}, digests: initial, liveReported: map[string]checks.SensitiveFileState{}}
	return s, SensitiveFileEvent{PID: 1 << 30, Dev: id.Dev, Ino: id.Ino, Comm: "writer"}, alerts, path
}

func TestSensitiveFileBPFSettlesPreWriteEvent(t *testing.T) {
	s, ev, alerts, path := sensitiveBurstFixture(t, 3)
	writes := sensitiveWrites{}
	// file_permission can arrive before the first write reaches the file.
	s.receive(writes, ev)
	if err := os.WriteFile(path, []byte("# finished\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writes.settle(s.reportWrite)
	final, _ := checks.NextSensitiveDigests(nil, []string{path})
	if len(alerts) != 2 || s.liveReported[path] != final[path] {
		t.Fatalf("got %d alerts, final state delivered = %v", len(alerts), s.liveReported[path] == final[path])
	}
}

func TestSensitiveFileBPFSettlesReplacementSeparately(t *testing.T) {
	s, ev, alerts, path := sensitiveBurstFixture(t, 5)
	writes := sensitiveWrites{}
	s.receive(writes, ev)
	s.receive(writes, ev)
	if err := os.WriteFile(path+".new", []byte("* * * * * root /tmp/example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
	writes.settle(s.reportWrite)
	final, contents := checks.NextSensitiveDigests(nil, []string{path})
	changes := 0
	for len(alerts) != 0 {
		f := <-alerts
		if strings.Contains(f.Message, "Content changed") && f.Severity == alert.High && !strings.Contains(f.Details, "PID:") {
			changes++
		}
	}
	if changes != 1 || s.liveReported[path] == final[path] || len(checks.DiffSensitiveWatchset(s.digests, final, contents, s.liveReported)) != 0 {
		t.Fatalf("replacement reports = %d, live state = %+v, baseline = %+v", changes, s.liveReported[path], s.digests[path])
	}
}

func TestSensitiveFileBPFRetriesSettledSnapshot(t *testing.T) {
	s, ev, alerts, path := sensitiveBurstFixture(t, 1)
	writes := sensitiveWrites{}
	s.receive(writes, ev)
	s.receive(writes, ev)
	if err := os.WriteFile(path, []byte("* * * * * root /tmp/example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	final, _ := checks.NextSensitiveDigests(nil, []string{path})
	writes.settle(s.reportWrite)
	if len(alerts) != 1 || s.liveReported[path] == final[path] {
		t.Fatal("a full channel acknowledged the final state")
	}
	<-alerts
	if err := os.WriteFile(path, []byte("# changed again\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.flushWrites(writes)
	if len(alerts) != 1 || s.liveReported[path] != final[path] {
		t.Fatal("settled state was not retried")
	}
	if f := <-alerts; f.Severity != alert.High || !strings.Contains(f.DedupKey, final[path].ContentDigest) {
		t.Fatalf("wrong retry: %+v", f)
	}
}

func TestSensitiveFileBPFShutdownParksBlockedFinalWrite(t *testing.T) {
	s, ev, alerts, path := sensitiveBurstFixture(t, 1)
	store, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	s.store = store
	writes := sensitiveWrites{}
	s.receive(writes, ev)
	s.receive(writes, ev)
	if err = os.WriteFile(path, []byte("* * * * * root /tmp/example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	final, _ := checks.NextSensitiveDigests(nil, []string{path})
	s.finishWrites(writes)
	parked, err := store.TakePendingFindings()
	if err != nil || len(parked) != 1 || len(alerts) != 1 || len(writes) != 0 {
		t.Fatalf("parked = %d, alerts = %d, active = %d, err = %v", len(parked), len(alerts), len(writes), err)
	}
	if parked[0].Severity != alert.High || !strings.Contains(parked[0].DedupKey, final[path].ContentDigest) {
		t.Fatalf("wrong pending finding: %+v", parked[0])
	}
}

func TestSensitiveFileBPFRefreshBeforeReplacementRetry(t *testing.T) {
	s, ev, alerts, path := sensitiveBurstFixture(t, 1)
	writes := sensitiveWrites{}
	s.receive(writes, ev)
	s.receive(writes, ev)
	if err := os.WriteFile(path+".new", []byte("# replacement\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
	writes.settle(s.reportWrite)
	if len(s.pending) != 1 || len(alerts) != 1 {
		t.Fatalf("pending = %d, alerts = %d", len(s.pending), len(alerts))
	}
	// A later refresh has already adopted another version of this path.
	if err := os.WriteFile(path, []byte("# refreshed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.digests, _ = checks.NextSensitiveDigests(s.digests, []string{path})
	refreshed := s.digests[path]
	<-alerts
	s.flushWrites(writes)
	if len(alerts) != 1 || s.digests[path] != refreshed || len(s.pending) != 0 {
		t.Fatal("retry must deliver the replacement without rolling back a later refresh")
	}
}

func TestSensitiveFileBPFRefreshBetweenFlushes(t *testing.T) {
	s, ev, alerts, path := sensitiveBurstFixture(t, 3)
	writes := sensitiveWrites{}
	s.receive(writes, ev)
	s.receive(writes, ev)
	s.flushWrites(writes)
	if err := os.WriteFile(path, []byte("# final before refresh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writes.settle(s.reportWrite)
	s.digests = s.refreshDigests([]string{path}, true)
	current, _ := checks.NextSensitiveDigests(nil, []string{path})
	if len(alerts) != 2 || s.digests[path] != current[path] || len(s.liveReported) != 0 {
		t.Fatalf("alerts = %d, baseline = %+v, live = %+v", len(alerts), s.digests[path], s.liveReported)
	}
	// A later write on the same inode still needs its own final check.
	s.receive(writes, ev)
	if err := os.WriteFile(path, []byte("* * * * * root /tmp/example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writes.settle(s.reportWrite)
	previous := s.digests[path]
	<-alerts
	s.digests = s.refreshDigests([]string{path}, true)
	if len(alerts) != 2 || len(s.pending) != 1 || s.digests[path] != previous {
		t.Fatal("refresh duplicated or acknowledged an undelivered write")
	}
	s.flushWrites(writes)
	s.digests = s.refreshDigests([]string{path}, true)
	current, _ = checks.NextSensitiveDigests(nil, []string{path})
	if len(alerts) != 3 || len(s.pending) != 0 || s.digests[path] != current[path] {
		t.Fatal("refresh did not adopt the delivered write")
	}
}

// A write that adds nothing to the last finding can still show that the writer
// is no longer below the panel.
func TestSensitiveFileBPFRepeatDropsBrokenAncestry(t *testing.T) {
	s, ev, alerts, _ := sensitiveBurstFixture(t, 8)
	ev = located(s, ev)
	old := checks.AncestryProvenance
	t.Cleanup(func() { checks.AncestryProvenance = old })
	write := func(last checks.SensitiveWrite, reason string, vanished bool) checks.SensitiveWrite {
		checks.AncestryProvenance = func(uint32) (string, bool) { return reason, vanished }
		return s.reportWrite(ev, last, false)
	}
	transactions := filepath.Join(t.TempDir(), "dnf.log")
	if err := os.WriteFile(transactions, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	restore := checks.SwapPackageEvidenceForTest(transactions)
	sent := write(write(checks.SensitiveWrite{}, panelToolAncestryReason, false), panelToolAncestryReason, false)
	broken := write(sent, "", false)
	if len(alerts) != 1 || sent.Severity != alert.Warning || !broken.Timestamp.Equal(sent.Timestamp) {
		t.Fatalf("%d findings, want one warning: %+v, then %+v", len(alerts), sent.Finding, broken.Finding)
	}
	restore()
	t.Cleanup(checks.SwapPackageEvidenceForTest())
	if got := write(sent, "", true).Severity; got != alert.Warning {
		t.Errorf("proven writer after exit = %v, want Warning", got)
	}
	if got := write(broken, "", true).Severity; got != alert.High {
		t.Errorf("broken chain after exit = %v, want High", got)
	}
}

func TestSensitiveFileBPFRechecksAncestryWithoutFinding(t *testing.T) {
	t.Cleanup(checks.SwapPackageEvidenceForTest())
	old := checks.AncestryProvenance
	t.Cleanup(func() { checks.AncestryProvenance = old })
	s, ev, alerts, path := sensitiveBurstFixture(t, 4)
	ev = located(s, ev)
	checks.AncestryProvenance = func(uint32) (string, bool) { return panelToolAncestryReason, false }
	first := s.reportWrite(ev, checks.SensitiveWrite{}, false)
	if first.Severity != alert.Warning || len(alerts) != 1 {
		t.Fatalf("first write = %+v, want one warning", first.Finding)
	}

	managed := []byte("# managed\n")
	if err := os.WriteFile(path, managed, 0o600); err != nil {
		t.Fatal(err)
	}
	checks.RecordSelfWrite(path, managed)
	intact := s.reportWrite(ev, first, false)
	checks.AncestryProvenance = func(uint32) (string, bool) { return "", false }
	broken := s.reportWrite(ev, first, false)
	if err := os.Rename(path, path+".away"); err != nil {
		t.Fatal(err)
	}
	moved := s.reportWrite(ev, first, false)
	if len(alerts) != 1 || !broken.Timestamp.Equal(first.Timestamp) || !moved.Timestamp.Equal(first.Timestamp) {
		t.Fatal("an intermediate check changed the reported finding")
	}

	if err := os.Rename(path+".away", path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("# finished\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	checks.AncestryProvenance = func(uint32) (string, bool) { return "", true }
	if got := s.reportWrite(ev, intact, true).Severity; got != alert.Warning {
		t.Errorf("proven writer after exit = %v, want Warning", got)
	}
	for name, prior := range map[string]checks.SensitiveWrite{"managed content": broken, "file moved": moved} {
		if got := s.reportWrite(ev, prior, true).Severity; got != alert.High {
			t.Errorf("%s: broken chain after exit = %v, want High", name, got)
		}
	}
}
