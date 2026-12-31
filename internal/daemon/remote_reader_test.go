package daemon

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/parseworker"
	"github.com/pidginhost/csm/internal/remotedata"
	"github.com/pidginhost/csm/internal/threatintel"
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
		remotedata.SetReader(nil)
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

func TestStopRemoteReaderBeforeProducerDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, err := parseworker.NewRemoteReader(parseworker.RemoteConfig{Launch: func(int) workerproc.Launcher {
			return func(context.Context) (workerproc.Process, error) {
				return nil, errors.New("unexpected launch")
			}
		}})
		if err != nil {
			t.Fatal(err)
		}
		d := &Daemon{remoteReader: r, stopCh: make(chan struct{})}
		remotedata.SetReader(r)
		defer remotedata.SetReader(nil)
		d.wg.Add(1)
		close(d.stopCh)
		done := make(chan struct{})
		go func() { d.stopParseWorkers(); close(done) }()
		synctest.Wait()
		if _, err := remotedata.CloudflareRanges(t.Context(), strings.NewReader("")); !errors.Is(err, remotedata.ErrNoReader) {
			t.Errorf("reader available during shutdown: %v", err)
		}
		d.wg.Done()
		<-done
		remotedata.SetReader(remotedata.InProcess{})
		d.stopParseWorkers()
		if _, err := remotedata.CloudflareRanges(t.Context(), strings.NewReader("192.0.2.0/24")); err != nil {
			t.Errorf("repeated cleanup detached the replacement: %v", err)
		}
	})
}

func TestBotRangeRefreshAllowsTimeForEachReader(t *testing.T) {
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	var requests int
	http.DefaultTransport = botBudgetTransport(func(req *http.Request) (*http.Response, error) {
		requests++
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})
	reader := &botBudgetReader{t: t}
	remotedata.SetReader(reader)
	defer remotedata.SetReader(nil)
	d := &Daemon{stopCh: make(chan struct{})}
	d.doBotRangesUpdate("")
	if requests != len(threatintel.DefaultRangeSources()) || reader.calls != requests {
		t.Errorf("got %d requests and %d reads", requests, reader.calls)
	}
}

type botBudgetTransport func(*http.Request) (*http.Response, error)

func (f botBudgetTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type botBudgetReader struct {
	t     *testing.T
	calls int
}

func (r *botBudgetReader) Read(ctx context.Context, _ remotedata.Request, _ io.Reader, _ func([]byte) error) error {
	r.calls++
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < 70*time.Second {
		r.t.Errorf("deadline does not cover the serial HTTP and worker calls: %v", time.Until(deadline))
	}
	return errors.New("no ranges")
}

func TestStoppingOldWorkersLeavesNewReaderInstalled(t *testing.T) {
	r, err := parseworker.NewRemoteReader(parseworker.RemoteConfig{Launch: func(int) workerproc.Launcher {
		return func(context.Context) (workerproc.Process, error) { return nil, errors.New("unexpected launch") }
	}})
	if err != nil {
		t.Fatal(err)
	}
	d := &Daemon{remoteReader: r}
	remotedata.SetReader(r)
	defer remotedata.SetReader(nil)
	remotedata.SetReader(remotedata.InProcess{})
	d.stopParseWorkers()
	if got, err := remotedata.CloudflareRanges(t.Context(), strings.NewReader("192.0.2.0/24")); err != nil || len(got) != 1 {
		t.Errorf("new reader detached: %v, %v", got, err)
	}
}

func TestParseWorkersInstallGeoIPReader(t *testing.T) {
	realStop, realLaunch := stopParseWorkerUnits, parseWorkerLauncher
	stopParseWorkerUnits = func(context.Context, string) error { return nil }
	parseWorkerLauncher = func(cfg workerproc.UnitConfig) workerproc.Launcher {
		if want, ok := map[string]uint64{"csm-parse-worker-geoip0": 0, "csm-parse-worker-geoip1": geoip.MaxDatabaseBytes}[cfg.Prefix]; ok && cfg.FileSizeLimit != want {
			t.Errorf("%s may write %d bytes, want %d", cfg.Prefix, cfg.FileSizeLimit, want)
		}
		return func(context.Context) (workerproc.Process, error) { return nil, errors.New("systemd-run missing") }
	}
	t.Cleanup(func() {
		stopParseWorkerUnits, parseWorkerLauncher = realStop, realLaunch
		remotedata.SetReader(nil)
	})
	allowParseWorkerCommand(t)

	d := &Daemon{binaryPath: "/opt/csm/csm", alertCh: make(chan alert.Finding, 8)}
	if err := d.initParseWorkers(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.stopParseWorkers)
	if q, ok := d.QueueStatuses()["geoip_parse.requests"]; !ok || q.Status != "ok" || q.Capacity != parseworker.GeoIPSlots {
		t.Errorf("queue row = %+v, published %v", q, ok)
	}
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := d.geoipReader.Verify(context.Background(), f); !errors.Is(err, workerproc.ErrSpawn) {
		t.Errorf("err = %v, want ErrSpawn", err)
	}
	if fs := isolationFindings(d.alertCh); len(fs) != 1 || !strings.Contains(fs[0].Message, "GeoIP") {
		t.Errorf("findings = %+v, want one naming GeoIP", fs)
	}
	d.stopParseWorkers()
	if err := d.geoipReader.Verify(context.Background(), f); err == nil || errors.Is(err, workerproc.ErrSpawn) {
		t.Errorf("err = %v after shutdown", err)
	}
}
