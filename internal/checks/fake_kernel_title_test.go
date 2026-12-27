package checks

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// Celery puts its whole title in brackets. Only a title that passes for a
// kernel thread may be Critical, because that is what stops the process.
func TestCheckFakeKernelThreadsJudgesTheTitle(t *testing.T) {
	for _, tc := range []struct {
		name, comm, cmdline string
		want                alert.Severity
	}{
		{"Celery main process", "[celeryd: celer", "[celeryd: celery@host:MainProcess] -active- (worker -A proj)", alert.High},
		{"Celery pool worker", "[celeryd: celer", "[celeryd: celery@host:ForkPoolWorker-1]", alert.High},
		{"Celery beat", "[celery beat] ", "[celery beat] ", alert.High},
		{"truncated worker title", "[background-job", "[background-job worker]", alert.High},
		{"script with brackets", "[id].js", "node\x00[id].js", alert.High},
		{"userspace parent is PID 2", "python3", "[worker pool]", alert.High},

		{"kernel thread name", "python3", "[kworker/0:1]", alert.Critical},
		{"thread manager", "python3", "[kthreadd worker]", alert.Critical},
		{"explicit kernel thread", "python3", "[migration task]", alert.Critical},
		{"named thread with suffix", "python3", "[kworker/0:1]:1", alert.Critical},
		{"thread name only", "[kworker/u8:2-ev", "python3\x00app.py", alert.Critical},
		{"trailing arguments", "python3", "[kworker/0:1]\x00-o\x00pool", alert.Critical},
		{"padded inside", "python3", "[ kworker/0:1 ]", alert.Critical},
		{"no closing bracket", "python3", "[kworker/0:1", alert.Critical},
		{"a thread this host lacks", "python3", "[nfsd]", alert.Critical},
		{"second word", "python3", "[kworker/0:1 events]", alert.Critical},
		{"second word after a wide space", "python3", "[kworker/0:1\u00a0events]", alert.Critical},
		{"second argument", "python3", "[kworker/0:1\x00events]", alert.Critical},
		{"thread name behind a Celery title", "[kworker/0:1]", "[celery beat]", alert.Critical},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := map[string]string{
				"/proc/2/status":   "Name:\tkthreadd\nPPid:\t0\nUid:\t0\t0\t0\t0\n",
				"/proc/42/status":  "Name:\t" + tc.comm + "\nPPid:\t1\nUid:\t1001\t1001\t1001\t1001\n",
				"/proc/900/status": "Name:\tkworker/3:0-mm_percpu_wq\nPPid:\t2\nUid:\t0\t0\t0\t0\n",
				// Its name comes from the account that started it.
				"/proc/901/status": "Name:\tcelery\nPPid:\t1\nUid:\t0\t0\t0\t0\n",
				"/proc/902/status": "Name:\tworker\nPPid:\t2\nKthread:\t0\nUid:\t0\t0\t0\t0\n",
				"/proc/903/status": "Name:\tmigration/0\nPPid:\t1\nKthread:\t1\nUid:\t0\t0\t0\t0\n",
			}
			withMockOS(t, &mockOS{
				readDir: procDir("2", "42", "900", "901", "902", "903"),
				readFile: func(name string) ([]byte, error) {
					if data, ok := status[name]; ok {
						return []byte(data), nil
					}
					if name == "/proc/42/cmdline" {
						return []byte(tc.cmdline + "\x00"), nil
					}
					return nil, os.ErrNotExist
				},
				readlink: func(string) (string, error) { return "/home/alice/venv/bin/python3.11", nil },
			})
			got := CheckFakeKernelThreads(context.Background(), &config.Config{}, nil)
			if len(got) != 1 || got[0].PID != 42 || got[0].Severity != tc.want {
				t.Fatalf("findings = %+v, want one %v for PID 42", got, tc.want)
			}
			if masks := strings.Contains(got[0].Message, "masquerading"); masks != (tc.want == alert.Critical) {
				t.Errorf("message = %q for severity %v", got[0].Message, tc.want)
			}
		})
	}
}

// At exec the name is that of the program file, cut to 15 bytes.
func TestEvaluateExecBracketedName(t *testing.T) {
	for comm, want := range map[string]int{
		"[kworker/0:1]": 1, "[kworker/u8:2-e": 1, "[a b]": 1,
		"[": 0, "python3": 0, "[id].js": 0, "[draft": 0,
	} {
		var got int
		for _, f := range EvaluateExec(1001, 42, comm, "/home/alice/bin/"+comm, "bash") {
			if f.Check == "fake_kernel_thread" && f.Severity == alert.Critical {
				got++
			}
		}
		if got != want {
			t.Errorf("%q: %d findings, want %d", comm, got, want)
		}
	}
}
