package daemon

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/remotedata"
	"github.com/pidginhost/csm/internal/workerproc"
)

// The daemon has remote replies parsed in units from startup until shutdown,
// and a host that cannot start them hears about it.
func TestParseWorkersInstallRemoteReader(t *testing.T) {
	realStop, realLaunch := stopParseWorkerUnits, parseWorkerLauncher
	stopParseWorkerUnits = func(context.Context, string) error { return nil }
	launches := 0
	parseWorkerLauncher = func(cfg workerproc.UnitConfig) workerproc.Launcher {
		if strings.HasPrefix(cfg.Prefix, "csm-parse-worker-remote") && cfg.FileSizeLimit < remotedata.MaxReplyBytes {
			t.Errorf("%s may write %d bytes, less than a reply", cfg.Prefix, cfg.FileSizeLimit)
		}
		return func(context.Context) (workerproc.Process, error) {
			launches++
			return nil, errors.New("systemd-run missing")
		}
	}
	t.Cleanup(func() {
		stopParseWorkerUnits, parseWorkerLauncher = realStop, realLaunch
		remotedata.SetReader(remotedata.InProcess{})
	})
	allowParseWorkerCommand(t)
	remotedata.SetReader(nil)

	d := &Daemon{binaryPath: "/opt/csm/csm", alertCh: make(chan alert.Finding, 8)}
	if err := d.initParseWorkers(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.stopParseWorkers)
	if q, ok := d.QueueStatuses()["remote_parse.requests"]; !ok || q.Status != "ok" || q.Capacity != len(remotedata.Kinds()) {
		t.Errorf("queue row = %+v, published %v", q, ok)
	}
	if launches != 0 {
		t.Errorf("%d workers started before a reply came", launches)
	}
	if _, err := remotedata.CloudflareRanges(context.Background(), strings.NewReader("173.245.48.0/20\n")); !errors.Is(err, workerproc.ErrSpawn) {
		t.Errorf("err = %v, want ErrSpawn", err)
	}
	if fs := isolationFindings(d.alertCh); len(fs) != 1 || fs[0].Severity != alert.Critical || !strings.Contains(fs[0].Message, "reputation") {
		t.Errorf("findings = %+v, want one Critical naming the replies", fs)
	}

	d.stopParseWorkers()
	if _, err := remotedata.CloudflareRanges(context.Background(), strings.NewReader("")); !errors.Is(err, remotedata.ErrNoReader) {
		t.Errorf("after shutdown err = %v, want ErrNoReader", err)
	}
}
