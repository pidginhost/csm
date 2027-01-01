package health

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/kmitigation"
	"github.com/pidginhost/csm/internal/queuehealth"
)

type fakeProvider struct {
	queues               map[string]queuehealth.Status
	hostname             string
	started              time.Time
	watchers             map[string]bool
	storeOK              bool
	storeMB              float64
	severities           map[string]int
	blocklist            int
	incidentsOpen        int
	bpfEnforcementActive bool
	historyCount         int
	dryRunBlocks         int
	automation           AutomationStatus
	mode                 string
	attribution          *CorrelationAttribution
}

func (f *fakeProvider) QueueStatuses() map[string]queuehealth.Status { return f.queues }

func (f *fakeProvider) Hostname() string                 { return f.hostname }
func (f *fakeProvider) StartedAt() time.Time             { return f.started }
func (f *fakeProvider) WatcherStatuses() map[string]bool { return f.watchers }
func (f *fakeProvider) StoreHealthy() bool               { return f.storeOK }
func (f *fakeProvider) StoreSizeMB() float64             { return f.storeMB }
func (f *fakeProvider) SeverityCounts() map[string]int   { return f.severities }
func (f *fakeProvider) BlocklistSize() int               { return f.blocklist }
func (f *fakeProvider) IncidentsOpen() int               { return f.incidentsOpen }
func (f *fakeProvider) BPFEnforcementActive() bool       { return f.bpfEnforcementActive }
func (f *fakeProvider) HistoryCount() int                { return f.historyCount }
func (f *fakeProvider) LatestScan() time.Time            { return time.Time{} }
func (f *fakeProvider) BaselineAt() time.Time            { return time.Time{} }
func (f *fakeProvider) ConfigHash() string               { return "abc" }
func (f *fakeProvider) BinaryHash() string               { return "def" }
func (f *fakeProvider) DryRunBlocksCount() int           { return f.dryRunBlocks }
func (f *fakeProvider) AutomationStatus() AutomationStatus {
	if reflect.DeepEqual(f.automation, AutomationStatus{}) {
		return AutomationStatus{DryRunBlocks: f.dryRunBlocks}
	}
	return f.automation
}
func (f *fakeProvider) UpdateInfo() UpdateInfo { return UpdateInfo{} }
func (f *fakeProvider) Mode() string           { return f.mode }
func (f *fakeProvider) CorrelationAttribution() *CorrelationAttribution {
	return f.attribution
}

func TestBuild_PopulatesAllFields(t *testing.T) {
	p := &fakeProvider{
		hostname:      "test.host",
		started:       time.Now().Add(-30 * time.Minute),
		watchers:      map[string]bool{"fanotify": true},
		storeOK:       true,
		storeMB:       12.5,
		severities:    map[string]int{"high": 3},
		blocklist:     17,
		incidentsOpen: 5,
		dryRunBlocks:  4,
		automation: AutomationStatus{
			AutoResponseEnabled: true,
			AutoResponseDryRun:  true,
			DryRunBlocks:        4,
			ChallengePending:    2,
		},
	}
	snap := Build(p, "2.12.0", []string{"webhook.phpanel"})
	if snap.Hostname != "test.host" {
		t.Fatalf("hostname not set")
	}
	if snap.UptimeSec < 1700 || snap.UptimeSec > 2000 {
		t.Fatalf("expected ~1800s uptime, got %d", snap.UptimeSec)
	}
	if snap.BlocklistSize != 17 {
		t.Fatalf("blocklist size mismatch")
	}
	if snap.IncidentsOpen != 5 {
		t.Fatalf("incidents open mismatch")
	}
	if snap.OverallStatus() != "ok" {
		t.Fatalf("expected ok, got %s", snap.OverallStatus())
	}
	if len(snap.Capabilities) != 1 || snap.Capabilities[0] != "webhook.phpanel" {
		t.Fatalf("capabilities not propagated")
	}
	if snap.DryRunBlocks != 4 {
		t.Fatalf("dry-run block count mismatch: %d", snap.DryRunBlocks)
	}
	if !snap.Automation.AutoResponseEnabled || snap.Automation.ChallengePending != 2 {
		t.Fatalf("automation status not propagated: %+v", snap.Automation)
	}
}

func TestBuildIncludesBPFEnforcementActive(t *testing.T) {
	p := &fakeProvider{bpfEnforcementActive: true}
	snap := Build(p, "v1.2.3", []string{})
	if !snap.BPFEnforcementActive {
		t.Errorf("BPFEnforcementActive: want true")
	}
}

// The posture an operator chose has to be visible where they already look:
// status --json, the API status endpoint and doctor all read this snapshot.
func TestBuildReportsOperatingMode(t *testing.T) {
	p := &fakeProvider{mode: "observe"}
	snap := Build(p, "v1.2.3", []string{})
	if snap.Mode != "observe" {
		t.Errorf("snapshot mode = %q, want observe", snap.Mode)
	}
}

// Status names the backend each live monitor runs on, including none, so a
// host without the kernel support for one says so.
func TestBuildReportsActiveBackends(t *testing.T) {
	restoreActive(t, "placement", "sensitive_files")
	bpf.SetActive("placement", bpf.BackendNone)
	bpf.SetActive("sensitive_files", bpf.BackendLegacy)
	snap := Build(&fakeProvider{}, "v1.2.3", nil)
	if snap.Backends["placement"] != bpf.BackendNone || snap.Backends["sensitive_files"] != bpf.BackendLegacy {
		t.Fatalf("backends %v, want placement none and sensitive_files legacy", snap.Backends)
	}
	bpf.SetActive("placement", bpf.BackendBPF)
	if snap.Backends["placement"] != bpf.BackendNone {
		t.Fatal("snapshot shares the live backend map")
	}
}

// A running backend can still leave a watch root out; status names it.
func TestBuildReportsUncoveredWatchRoots(t *testing.T) {
	t.Cleanup(func() { bpf.SetUncovered("placement", nil) })
	if snap := Build(&fakeProvider{}, "v1.2.3", nil); snap.BackendsUncovered != nil {
		t.Fatalf("uncovered roots %v before any report", snap.BackendsUncovered)
	}
	bpf.SetUncovered("placement", []string{"/home"})
	snap := Build(&fakeProvider{}, "v1.2.3", nil)
	if got := snap.BackendsUncovered["placement"]; len(got) != 1 || got[0] != "/home" {
		t.Fatalf("uncovered roots %v, want /home", snap.BackendsUncovered)
	}
	bpf.SetUncovered("placement", nil)
	if got := Build(&fakeProvider{}, "v1.2.3", nil).BackendsUncovered; len(got) != 0 {
		t.Fatalf("uncovered roots %v after full coverage", got)
	}
	if len(snap.BackendsUncovered["placement"]) != 1 {
		t.Fatal("snapshot shares the live map")
	}
}

// restoreActive puts the process-wide backend kinds back after a test.
func restoreActive(t *testing.T, features ...string) {
	t.Helper()
	for _, f := range features {
		prev := bpf.ActiveKind(f)
		t.Cleanup(func() { bpf.SetActive(f, prev) })
	}
}

// Status lists each kernel mitigation with its mode and the reason it is
// off, and always as a list so clients never see null.
func TestBuildReportsKernelMitigations(t *testing.T) {
	raw, err := json.Marshal(Build(&fakeProvider{}, "v1.2.3", nil))
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err = json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	if _, ok := wire["kernel_mitigations"].([]any); !ok {
		t.Fatalf("kernel_mitigations = %#v, want a JSON list", wire["kernel_mitigations"])
	}

	entry := kmitigation.Entry{ID: "health-test-entry", CVEs: []string{"CVE-2026-0001"}}
	kmitigation.Record(entry, kmitigation.Resolution{Mode: kmitigation.ModeOff, Reason: "livepatched by KernelCare"}, nil)
	snap := Build(&fakeProvider{}, "v1.2.3", nil)
	for _, st := range snap.KernelMitigations {
		if st.ID == entry.ID {
			if st.Mode != kmitigation.ModeOff || st.Reason != "livepatched by KernelCare" || len(st.CVEs) != 1 {
				t.Fatalf("status = %+v", st)
			}
			return
		}
	}
	t.Fatalf("kernel mitigations %+v lack %s", snap.KernelMitigations, entry.ID)
}
