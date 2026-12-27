//go:build linux

package yaraworker

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/pidginhost/csm/internal/workerproc"
	"github.com/pidginhost/csm/internal/yara"
	"github.com/pidginhost/csm/internal/yaraipc"
)

type archiveRules struct{ fakeRules }

func (*archiveRules) Count() int { return 1 }
func (*archiveRules) ScanPharChecked(_ []byte, whole bool) ([]yara.Match, error) {
	if whole {
		return []yara.Match{{RuleName: "both"}}, nil
	}
	return []yara.Match{{RuleName: "parts"}}, nil
}

func TestPharWorkerUsesArchiveScanner(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "sample")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err = f.WriteString("example"); err != nil {
		t.Fatal(err)
	}
	w := worker{rules: &archiveRules{}}
	for whole, want := range map[bool]string{true: "both", false: "parts"} {
		args, err := json.Marshal(yaraipc.ScanFDArgs{MaxBytes: 7, Phar: true, Whole: whole})
		if err != nil {
			t.Fatal(err)
		}
		reply, _ := w.scan(workerproc.Frame{Payload: args}, f)
		hits, err := yaraipc.DecodeScanReply(reply.Payload)
		if err != nil || len(hits) != 1 || hits[0].RuleName != want {
			t.Errorf("whole %v: got %+v, %v, %s", whole, hits, err, reply.Error)
		}
	}
}
