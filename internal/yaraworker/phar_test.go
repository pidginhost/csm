//go:build linux

package yaraworker

import (
	"os"
	"testing"

	"github.com/pidginhost/csm/internal/phar/phartest"
	"github.com/pidginhost/csm/internal/yara"
)

// The archive is unpacked in the worker, never in the daemon.
func TestWorkerScansPharPartByPart(t *testing.T) {
	b := newBackend(t, &backendFixture{})
	if err := b.Reload(); err != nil {
		t.Fatal(err)
	}
	data := phartest.Archive{Members: []phartest.Member{
		{Name: "a.php", Data: "clean"}, {Name: "b.php", Data: "something evil that is packed, evil evil evil", Gzip: true},
	}}.Bytes()
	if got := ruleNames(t, b, string(data)); len(got) != 0 {
		t.Fatalf("the packed member matches without unpacking: %v", got)
	}
	f, err := os.Open(tempFile(t, string(data)).Name())
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	byBytes, bytesErr := yara.ScanBytesChecked(b, "tool.phar", data)
	byFD, fdErr := yara.ScanFileDescriptorChecked(b, "tool.phar", f, int64(len(data)))
	for name, got := range map[string][]yara.Match{"bytes": byBytes, "descriptor": byFD} {
		if len(got) != 1 || got[0].RuleName != "evil" || got[0].Part != `member "b.php"` {
			t.Errorf("%s: matches = %+v (%v, %v)", name, got, bytesErr, fdErr)
		}
	}

	page := phartest.Archive{Members: []phartest.Member{{Name: "a", Data: "an ev"}, {Name: "b", Data: "il page"}}}.Bytes()
	for path, want := range map[string]int{"page.html": 1, "page.php": 0} {
		got, err := yara.ScanSnapshotChecked(b, path, ".php", page, int64(len(page)))
		if err != nil || len(got) != want || want > 0 && got[0].Part != "" {
			t.Errorf("%s run as PHP: matches = %+v, %v, want %d in one piece", path, got, err, want)
		}
	}
}
