package kmitigation

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/bpf"
)

// The entry runs on every host with a ring buffer, whatever its kernel
// config or livepatches, and can never refuse anything.
func TestUnexplainedRootEntryResolves(t *testing.T) {
	e := UnexplainedRoot
	if e.ID != "unexplained-root" || e.Owner != "" || e.Spec != nil {
		t.Fatalf("entry = %+v", e)
	}
	for _, f := range []HostFacts{
		{},
		{KernelConfig: "# CONFIG_BPF_LSM is not set\n", KernelConfigReadable: true},
		{KernelCarePatchInfo: "kpatch-cve: CVE-2026-31431"},
	} {
		if app := Applicable(e, f); !app.Applicable {
			t.Fatalf("Applicable(%+v) = %+v, want applicable", f, app)
		}
	}
	app := Applicability{Applicable: true}
	ringbuf := bpf.Capabilities{Ringbuf: true}
	for _, tc := range []struct {
		configured Configured
		observe    bool
		caps       bpf.Capabilities
		want       Resolution
	}{
		{"", false, ringbuf, Resolution{Mode: ModeDetect}},
		{ConfiguredAuto, false, ringbuf, Resolution{Mode: ModeDetect}},
		{ConfiguredDetect, false, ringbuf, Resolution{Mode: ModeDetect}},
		{ConfiguredBlock, false, ringbuf, Resolution{Mode: ModeDetect, Reason: "entry can only detect"}},
		{ConfiguredBlock, true, ringbuf, Resolution{Mode: ModeDetect, Reason: "entry can only detect"}},
		{ConfiguredOff, false, ringbuf, Resolution{Mode: ModeOff, Reason: "disabled by config"}},
		{"", false, bpf.Capabilities{LSMAttach: true}, Resolution{Mode: ModeOff, Reason: "kernel lacks BPF ring buffer"}},
	} {
		if got := Resolve(e, tc.configured, tc.observe, app, tc.caps, true); got != tc.want {
			t.Errorf("Resolve(%q, observe=%v, %+v) = %+v, want %+v", tc.configured, tc.observe, tc.caps, got, tc.want)
		}
	}
}

func TestUnexplainedRootStatusListsNoCVEsAsArray(t *testing.T) {
	resetStatusesForTest(t)
	Record(UnexplainedRoot, Resolution{Mode: ModeDetect}, nil)
	b, err := json.Marshal(StatusList(Statuses()))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"id":"unexplained-root","cves":[]`) {
		t.Fatalf("status JSON = %s, want an empty cves array", b)
	}
}
