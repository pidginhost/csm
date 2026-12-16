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
		writes.add(ev, s.reportWrite)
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
