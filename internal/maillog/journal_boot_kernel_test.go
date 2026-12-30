//go:build linux && journal && kernelintegration

package maillog

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// In a container, a sandboxed service can see the host's boot id while
// journald records the container's. The reader still delivers.
func TestKernelJournalOtherBootView(t *testing.T) {
	const view = "/proc/sys/kernel/random/boot_id"
	if os.Getenv("CSM_BOOT_VIEW") == "" {
		fake := filepath.Join(t.TempDir(), "boot_id")
		if err := os.WriteFile(fake, []byte("01234567-89ab-4def-8123-456789abcdef\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// A new process, because libsystemd remembers the id it read.
		cmd := exec.CommandContext(t.Context(), "unshare", "--mount", "sh", "-c",
			`mount --bind "$1" "$2" && exec "$3" -test.run='^TestKernelJournalOtherBootView$'`, "sh", fake, view, os.Args[0])
		cmd.Env = append(os.Environ(), "CSM_BOOT_VIEW=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, output)
		}
		return
	}
	ident := fmt.Sprint("csm-view-", time.Now().UnixNano())
	lines, err := NewJournalReaderFor(nil, []string{ident}, NewQueue()).Run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if output, err := exec.CommandContext(t.Context(), "logger", "--socket-errors=on", "-t", ident, "live").CombinedOutput(); err != nil {
		t.Fatalf("logger: %v: %s", err, output)
	}
	select {
	case line, ok := <-lines:
		if !ok || !strings.Contains(line.Message, ident) {
			t.Fatalf("got %+v", line)
		}
		line.Process(func(Line) bool { return true })
	case <-time.After(10 * time.Second):
		t.Fatal("the new entry was not delivered")
	}
}
