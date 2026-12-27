package daemon

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/phar"
	"github.com/pidginhost/csm/internal/phar/phartest"
	"github.com/pidginhost/csm/internal/signatures"
	"github.com/pidginhost/csm/internal/workerproc"
	"github.com/pidginhost/csm/internal/yara"
)

type pharSplitterFunc func([]byte) ([]phar.Part, bool)

func (f pharSplitterFunc) SplitPhar(data []byte) ([]phar.Part, bool) { return f(data) }

type pharFanotifyBackend struct{ cleanYARABackend }

func (pharFanotifyBackend) ScanPharChecked([]byte) ([]yara.Match, error) {
	return []yara.Match{{RuleName: "phar_test", Part: `member "b.php"`}}, nil
}

func TestRealtimeJudgesPharMembersAlone(t *testing.T) {
	useShippedRules(t)
	signatures.SetPharSplitter(pharSplitterFunc(phar.Split))
	t.Cleanup(func() { signatures.SetPharSplitter(nil) })
	alerts := make(chan alert.Finding, 8)
	fm := &FileMonitor{cfg: &config.Config{}, alertCh: alerts}
	scan := func(name string, data []byte) []alert.Finding {
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		fm.runSignatureScan(data, path, ".php", "")
		var got []alert.Finding
		for len(alerts) > 0 {
			got = append(got, <-alerts)
		}
		return got
	}

	if got := scan("tool.php", phartest.Vendored(false)); len(got) != 0 {
		t.Errorf("a tool with two unrelated libraries: %+v", got)
	}
	proxy := phartest.Archive{Members: []phartest.Member{{Name: "b.php", Data: phartest.ProxyHead + phartest.ProxyTail, Gzip: true}}}.Bytes()
	const member = "\nMatched inside the PHP archive: member \"b.php\""
	if got := scan("proxy.php", proxy); len(got) == 0 || got[0].Check != "signature_match_realtime" || got[0].ContentSHA256 != fmt.Sprintf("%x", sha256.Sum256(proxy)) || !strings.Contains(got[0].Details, member) {
		t.Errorf("a proxy in a member: %+v", got)
	}

	yara.SetActive(pharFanotifyBackend{})
	t.Cleanup(func() { yara.SetActive(nil) })
	if got := scan("tool.php", phartest.Vendored(false)); len(got) != 1 || got[0].Check != "yara_match_realtime" || got[0].ContentSHA256 != fmt.Sprintf("%x", sha256.Sum256(phartest.Vendored(false))) || !strings.Contains(got[0].Details, member) {
		t.Errorf("a YARA match in a member: %+v", got)
	}
}

// The daemon never unpacks an archive itself. Without its worker the archive
// is scanned as one piece.
func TestSignatureScanSplitsPharInParseWorker(t *testing.T) {
	useShippedRules(t)
	realStop, realLaunch := stopParseWorkerUnits, parseWorkerLauncher
	t.Cleanup(func() { stopParseWorkerUnits, parseWorkerLauncher = realStop, realLaunch })
	stopParseWorkerUnits = func(context.Context, string) error { return nil }
	allowParseWorkerCommand(t)
	var started []string
	parseWorkerLauncher = func(cfg workerproc.UnitConfig) workerproc.Launcher {
		return func(context.Context) (workerproc.Process, error) {
			started = append(started, cfg.Prefix)
			return nil, errors.New("no units in tests")
		}
	}
	d := &Daemon{binaryPath: "/opt/csm/csm", cfg: &config.Config{}, alertCh: make(chan alert.Finding, 8)}
	if err := d.initParseWorkers(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.stopParseWorkers)
	for range 2 {
		if len(signatures.Global().ScanContent(phartest.Vendored(false), ".php")) == 0 {
			t.Error("the archive was not scanned as one piece")
		}
		// The second scan runs after shutdown.
		d.stopParseWorkers()
	}
	if len(started) != 1 || started[0] != "csm-parse-worker-zip0" {
		t.Errorf("workers started: %q", started)
	}
}

func TestRealtimePharUsesActualPathAndSize(t *testing.T) {
	yara.SetActive(pharFanotifyBackend{})
	t.Cleanup(func() { yara.SetActive(nil) })
	data := phartest.Vendored(false)
	alerts := make(chan alert.Finding, 4)
	fm := &FileMonitor{cfg: &config.Config{}, alertCh: alerts}
	for _, tc := range []struct {
		name  string
		extra int64
	}{{"page.html", 0}, {"prefix.php", 1}} {
		path := filepath.Join(t.TempDir(), tc.name)
		if fm.runSignatureScanWithSize(data, int64(len(data))+tc.extra, path, ".php", "", -1, nil) {
			t.Errorf("%s reached the archive backend", tc.name)
		}
	}
}
