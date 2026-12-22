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
		readDir: func(path string) ([]os.DirEntry, error) {
			if path == "/proc" {
				return []os.DirEntry{dirEntry("500", true), dirEntry("600", true), dirEntry("700", true)}, nil
			}
			return nil, os.ErrNotExist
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

	check := func(name string, findings []alert.Finding, want map[int]string, count int) {
		t.Helper()
		seen := 0
		for _, f := range findings {
			if f.Message != "Process running from suspicious path: /tmp/payload" {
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
		if seen != count {
			t.Errorf("%s: got %d suspicious path findings, want %d", name, seen, count)
		}
	}

	want := map[int]string{500: "/proc/500/root/tmp/payload"}
	check("periodic", CheckSuspiciousProcesses(context.Background(), &config.Config{}, nil), want, 3)
	for _, pid := range []uint32{500, 600, 700} {
		check("live", EvaluateExec(1001, pid, "payload", "/tmp/payload", "sh"), want, 1)
	}
}

func TestForeignRootExecutableDetails(t *testing.T) {
	withMockOS(t, &mockOS{readlink: func(name string) (string, error) {
		switch name {
		case "/proc/1/ns/mnt":
			return "mnt:[1]", nil
		case "/proc/500/ns/mnt":
			return "mnt:[2]", nil
		}
		return "", os.ErrNotExist
	}})
	for _, exe := range []string{"./tmp/program", "/tmp/program (deleted)", "/tmp/../../program"} {
		got := EvaluateExec(1001, 500, "program", exe, "sh")
		if len(got) != 1 || got[0].Message != "Process running from suspicious path: "+exe {
			t.Fatalf("%q: changed finding identity", exe)
		}
		if !strings.Contains(got[0].Details, "/proc/500/exe") || strings.Contains(got[0].Details, "/proc/500/root") {
			t.Errorf("%q: misleading host path: %s", exe, got[0].Details)
		}
	}
}
