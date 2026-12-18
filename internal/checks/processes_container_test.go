package checks

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// A path read from a process in a container or a jail names a file in that
// process's own file tree. The same path on the host is another file, so the
// finding must say where to look.
func TestSuspiciousPathFindingNamesForeignRoot(t *testing.T) {
	links := map[string]string{
		"/proc/1/ns/mnt":   "mnt:[4026531841]",
		"/proc/500/ns/mnt": "mnt:[4026532500]", // container
		"/proc/600/ns/mnt": "mnt:[4026531841]", // host
		"/proc/500/exe":    "/tmp/payload",
		"/proc/600/exe":    "/tmp/payload",
		"/proc/700/exe":    "/tmp/payload", // exited: namespace unreadable
	}
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			if pattern == "/proc/[0-9]*/exe" {
				return []string{"/proc/500/exe", "/proc/600/exe", "/proc/700/exe"}, nil
			}
			return nil, nil
		},
		readFile: func(name string) ([]byte, error) {
			if strings.HasSuffix(name, "/status") {
				return []byte("Name:\tpayload\nPPid:\t1\nUid:\t1001\t1001\t1001\t1001\n"), nil
			}
			return nil, os.ErrNotExist
		},
		readlink: func(name string) (string, error) {
			if v, ok := links[name]; ok {
				return v, nil
			}
			return "", os.ErrNotExist
		},
	})

	check := func(name string, findings []alert.Finding, want map[int]string) {
		t.Helper()
		seen := 0
		for _, f := range findings {
			if !strings.HasPrefix(f.Message, "Process running from suspicious path: /tmp/payload") {
				continue
			}
			seen++
			root, foreign := want[f.PID]
			if got := strings.Contains(f.Details, "own mount namespace"); got != foreign {
				t.Errorf("%s pid %d: foreign root note = %v, want %v (%q)", name, f.PID, got, foreign, f.Details)
			}
			if foreign && !strings.Contains(f.Details, root) {
				t.Errorf("%s pid %d: details do not give %s: %q", name, f.PID, root, f.Details)
			}
		}
		if seen == 0 {
			t.Errorf("%s: no suspicious path finding", name)
		}
	}

	want := map[int]string{500: "/proc/500/root/tmp/payload"}
	check("periodic", CheckSuspiciousProcesses(context.Background(), &config.Config{}, nil), want)
	for _, pid := range []uint32{500, 600, 700} {
		check("live", EvaluateExec(1001, pid, "payload", "/tmp/payload", "sh"), want)
	}
}
